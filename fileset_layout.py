"""Segment placement and linker-authored split-segment relocations for filesets.

The v2 record grammar is documented by Apple's dyld mach_o/SplitSeg.cpp.
Section zero denotes the Mach-O header; other ordinals follow load-command order.
"""
from collections import Counter
import struct

PAGE = 0x4000
VALID_PAGE_SIZES = (0x1000, 0x4000)
MASK64 = (1 << 64) - 1


def align(value, alignment=PAGE):
    return (value + alignment - 1) & -alignment


def detect_page_size(cache=None, native=None):
    """Infer target kernel page size (0x4000 or 0x1000) from Mach-O fixups or segment alignment."""
    for image in (native, cache):
        if image is None or not hasattr(image, 'command') or not hasattr(image, 'data'):
            continue
        found = image.command(0x80000034)  # LC_DYLD_CHAINED_FIXUPS
        if found is None:
            continue
        dataoff, _ = struct.unpack_from('<II', image.data, found[0] + 8)
        _, starts_offset, _, _, _, _, _ = struct.unpack_from('<7I', image.data, dataoff)
        table = dataoff + starts_offset
        count, = struct.unpack_from('<I', image.data, table)
        for index in range(count):
            relative, = struct.unpack_from('<I', image.data, table + 4 + 4 * index)
            if not relative:
                continue
            _, page_size, _, _, _, _ = struct.unpack_from('<IHHQIH', image.data, table + relative)
            if page_size in VALID_PAGE_SIZES:
                return page_size
    for image in (native, cache):
        if image is None or not hasattr(image, 'segments'):
            continue
        non_zero = [s for s in image.segments if s.get('size') and s.get('name') != '__LINKEDIT']
        if non_zero and any((s['va'] % PAGE) or (s['size'] % PAGE) for s in non_zero):
            return 0x1000
    return PAGE


def split_references(image):
    found = image.command(0x1e)
    if found is None:
        raise ValueError('Native image has no split-segment relocation information')
    offset, size = struct.unpack_from('<II', image.data, found[0] + 8)
    blob = image.data[offset:offset + size]
    if len(blob) != size or not blob or blob[0] != 0x7f:
        raise ValueError('Expected complete split-segment v2 information')
    at = 1

    def uleb():
        nonlocal at
        result = 0
        for shift in range(0, 70, 7):
            if at >= len(blob):
                raise ValueError('Truncated split-segment ULEB')
            byte = blob[at]
            at += 1
            result |= (byte & 127) << shift
            if not byte & 128:
                if result > MASK64:
                    raise ValueError('Overflowing split-segment ULEB')
                return result
        raise ValueError('Overflowing split-segment ULEB')

    for _ in range(uleb()):
        source, target, count = uleb(), uleb(), uleb()
        if max(source, target) > len(image.sections):
            raise ValueError('Split-segment section ordinal is out of bounds')
        target_offset = 0
        for _ in range(count):
            target_offset += uleb()
            for _ in range(uleb()):
                kind, count_sources = uleb(), uleb()
                if not 1 <= kind <= 13:
                    raise ValueError(f'Invalid split-segment kind {kind}')
                source_offset = 0
                for _ in range(count_sources):
                    source_offset += uleb()
                    yield kind, source, source_offset, target, target_offset
    if any(blob[at:]):
        raise ValueError('Unexpected bytes after split-segment records')


def encode_uleb(value):
    if value < 0:
        raise ValueError('Negative ULEB')
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return result


class Layout:
    """Fit native segments around retained kexts, preserving their relative addresses."""
    def __init__(self, cache, native, closure, page_size=None):
        from kc_image import Image
        self.cache, self.native = cache, native
        self.page_size = detect_page_size(cache, native) if page_size is None else page_size
        if self.page_size not in VALID_PAGE_SIZES:
            raise ValueError(f'Unsupported page size: {self.page_size:#x}')
        self.roots = {s['name']: dict(s) for s in cache.segments}
        self.occupied = []
        self.retained_code = []
        for name, (_, offset) in cache.entries.items():
            if name == 'com.apple.kernel' or closure is not None and name not in closure:
                continue
            for segment in Image(cache.data, offset).segments:
                if segment['size'] and segment['name'] != '__LINKEDIT':
                    self.occupied.append((segment['va'], segment['va'] + segment['size']))
                if segment['name'] == '__TEXT_EXEC' and segment['filesize']:
                    self.retained_code.append((segment['va'], segment['va'] + segment['filesize'], name))
        self.placements = {}
        self.mapped = {}
        self.cursor = align(max(len(cache.data), max(s['va'] + s['size'] - cache.base
                                                  for s in cache.segments)))
        self.text_rodata = None
        # Native __TEXT (the entry's header, constants and strings) goes into a hole of the original __PRELINK_TEXT.
        # If even 4 KiB-aligned placement cannot hold all __TEXT sections, keep the Mach-O header in __PRELINK_TEXT
        # (preserving LC_FUNCTION_STARTS ordering) and move non-header read-only sections into __NATIVE_RODATA.
        self.place_text()
        const = self.roots['__DATA_CONST']
        self.reserve('__DATA_CONST', const['va'])
        self.reserve('__LASTDATA_CONST', align(self.end('__DATA_CONST')))
        # All native code follows selected kext code; XNU derives the kext-code
        # range from the start of native __TEXT_EXEC.
        code = self.roots['__TEXT_EXEC']
        end_kept = max([code['va']] + [end for begin, end in self.occupied
                                      if code['va'] <= begin < code['va'] + code['size']])
        self.reserve('__TEXT_EXEC', align(end_kept))
        self.reserve('__KLD', align(self.end('__TEXT_EXEC')))
        self.reserve('__LAST', self.end('__KLD'))
        code_end = self.end('__KLD')
        # The old kernel boot segment and prelink XML are replaceable, provided
        # no retained kext uses them. Move XML into its own mapping below.
        if code_end > self.roots['__DATA']['va']:
            raise ValueError(
                f'Native code would collide with collection data: '
                f'code_end={code_end:#x} > data_va={self.roots["__DATA"]["va"]:#x} '
                f'(excess={code_end - self.roots["__DATA"]["va"]:#x})'
            )
        self.roots.pop('__TEXT_BOOT_EXEC', None)
        code['size'] = code['filesize'] = code_end - code['va']
        data_deferred = self.place_data()
        link = self.roots['__LINKEDIT']
        for name in ('__LINKINFO', '__LINKEDIT'):
            self.reserve(name, self.allocate(self.segment(name)['size']))
        link['size'] = link['filesize'] = self.cursor - link['fileoff']
        # Reserve enough root-linkedit space for new starts/fixups tables. This
        # is derived from site counts, not a bound tied to one release.
        fixup_count = len(cache.fixups()) + len(native.fixups())
        self.table_begin = self.cursor
        self.allocate(align(fixup_count * 2 + len(native.function_starts()) * 10 + 0x10000))
        self.table_end = self.cursor
        link['size'] = link['filesize'] = self.cursor - link['fileoff']
        info = self.roots['__PRELINK_INFO']
        info['va'] = self.allocate(info['size'])
        info['fileoff'] = info['va'] - cache.base
        for name in ('__KLDDATA', '__BOOTDATA'):
            segment = self.segment(name)
            address = self.allocate(segment['size'])
            self.reserve(name, address)
            self.roots[name] = dict(segment, va=address, fileoff=address-cache.base,
                                    filesize=segment['size'])
        if data_deferred:
            segment = self.segment('__DATA')
            address = self.allocate(segment['size'])
            self.reserve('__DATA', address)
            self.roots['__NATIVE_DATA'] = dict(segment, name='__NATIVE_DATA', va=address,
                                               fileoff=address - cache.base, filesize=segment['size'])
        if self.text_rodata is not None:
            self.finalize_text_rodata(cache)
        # Zero-sized markers have distinct semantics even when their old
        # addresses alias a real segment. Relocate them by section ordinal.
        for segment in native.segments:
            if segment['name'] in self.placements:
                continue
            if segment['size']:
                raise ValueError(f'Unclassified native segment {segment["name"]}')
            if segment['name'] == '__PRELINK_DATA':
                # Zero-sized marker stays at the start of root __DATA even when
                # native __DATA is deferred to a separate __NATIVE_DATA segment.
                address = self.roots['__DATA']['va']
            else:
                address = self.end('__KLD')
            self.reserve(segment['name'], address)
        self.size = self.cursor
        self.validate()

    def place_data(self):
        """Place native __DATA in a file-backed free hole of root __DATA, or defer to a dedicated RW root segment."""
        size = self.segment('__DATA')['size']
        data_root = self.roots['__DATA']
        try:
            address = self.hole('__DATA', size)
        except ValueError:
            return True
        if address + size > data_root['va'] + data_root.get('filesize', data_root['size']):
            return True
        self.reserve('__DATA', address)
        return False

    def place_text(self):
        """Place native __TEXT in __PRELINK_TEXT, or split non-header read-only sections to __NATIVE_RODATA.

        Prefer a hole that holds whole kernel pages (page_size) below the next
        retained kext. If __PRELINK_TEXT has no hole wide enough for full
        page_size padding (as in coalesced collections where retained kext
        __TEXT headers pack at sub-page offsets inside the same read-only root
        mapping), fall back to fitting the used sections on whole 4 KiB pages
        below the next retained segment. If even that cannot fit, keep the
        Mach-O header in __PRELINK_TEXT and defer non-header read-only sections
        to a dedicated PAGE-aligned read-only root segment (__NATIVE_RODATA).
        """
        page_size = getattr(self, 'page_size', PAGE)
        used = self.used('__TEXT')
        needed = align(used, page_size)
        try:
            address = self.hole('__PRELINK_TEXT', needed)
            granularity = page_size
        except ValueError:
            if page_size != 0x1000:
                try:
                    address = self.hole('__PRELINK_TEXT', used)
                    granularity = 0x1000
                except ValueError:
                    return self.place_text_split()
            else:
                return self.place_text_split()
        self.reserve('__TEXT', address)
        room = self.room('__PRELINK_TEXT', address)
        self.mapped['__TEXT'] = min(self.segment('__TEXT')['size'], room // granularity * granularity)
        if used > self.mapped['__TEXT']:
            return self.place_text_split()
        return used, room

    def place_text_split(self):
        """Keep the native Mach-O header in __PRELINK_TEXT and defer read-only __TEXT sections."""
        page_size = getattr(self, 'page_size', PAGE)
        text_seg = self.segment('__TEXT')
        text_va = text_seg['va']
        text_fileoff = text_seg['fileoff']
        if text_va % PAGE:
            raise ValueError(f'Native __TEXT base is not {PAGE:#x}-aligned for split placement: {text_va:#x}')
        text_secs = [s for s in getattr(self.native, 'sections', []) if s.get('segment') == '__TEXT' and s['size']]
        if not text_secs:
            raise ValueError('Cannot split native __TEXT without non-empty sections')
        exec_flags = 0x80000000 | 0x00000400  # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        for sec in text_secs:
            if sec.get('flags', 0) & exec_flags:
                raise ValueError(f'Refusing to move executable __TEXT section {sec.get("name")} to __NATIVE_RODATA')
        first_sec_off = min(s['va'] - text_va for s in text_secs)
        used = max(s['va'] + s['size'] - text_va for s in text_secs)
        data = getattr(self.native, 'data', None)
        if data is not None and len(data) >= 24:
            sizeofcmds, = struct.unpack_from('<I', data, 20)
            # Reserve 72 bytes for the inner LC_SEGMENT_64(__NATIVE_RODATA) load command.
            header_end = 32 + sizeofcmds + 72
        else:
            header_end = first_sec_off
        if header_end > first_sec_off:
            raise ValueError(f'Native header ({header_end:#x}) overlaps first __TEXT section ({first_sec_off:#x})')
        try:
            hdr_addr = self.hole('__PRELINK_TEXT', align(header_end, page_size))
            hdr_gran = page_size
        except ValueError:
            if page_size == 0x1000:
                raise
            hdr_addr = self.hole('__PRELINK_TEXT', header_end)
            hdr_gran = 0x1000
        hdr_room = self.room('__PRELINK_TEXT', hdr_addr)
        hdr_span = align(header_end, hdr_gran)
        if hdr_span > hdr_room or hdr_span > text_seg['size']:
            raise ValueError(f'No room for native __TEXT header ({header_end:#x} bytes) in __PRELINK_TEXT: {hdr_room:#x} free')
        self.reserve('__TEXT', hdr_addr)
        self.mapped['__TEXT'] = hdr_span
        ro_off = (first_sec_off // PAGE) * PAGE
        ro_size = align(used - ro_off, PAGE)
        file_used = min(text_seg['filesize'], used)
        if file_used < first_sec_off:
            raise ValueError(f'Native __TEXT filesize ({text_seg["filesize"]:#x}) ends before first section ({first_sec_off:#x})')
        self.text_rodata = {
            'header_end': header_end,
            'split_off': first_sec_off,
            'ro_off': ro_off,
            'old_va': text_va + first_sec_off,
            'old_end': text_va + used,
            'old_fileoff': text_fileoff + first_sec_off,
            'old_fileend': text_fileoff + file_used,
            'copy_off': first_sec_off - ro_off,
            'copy_len': file_used - first_sec_off,
            'size': ro_size,
        }
        return header_end, hdr_room

    def finalize_text_rodata(self, cache):
        ro = self.text_rodata
        address = self.allocate(ro['size'])
        ro['va'] = address
        ro['fileoff'] = address - cache.base
        ro['filesize'] = ro['size']
        self.roots['__NATIVE_RODATA'] = {
            'name': '__NATIVE_RODATA',
            'va': address,
            'size': ro['size'],
            'fileoff': address - cache.base,
            'filesize': ro['size'],
            'maxprot': 1,   # VM_PROT_READ
            'initprot': 1,  # VM_PROT_READ
        }

    def segment(self, name):
        return next(s for s in self.native.segments if s['name'] == name)

    def allocate(self, size):
        address = self.cache.base + self.cursor
        self.cursor = align(self.cursor + size)
        return address

    def reserve(self, name, address):
        self.placements[name] = address

    def span(self, name):
        """Bytes of a native segment in the collection: its size, or for __TEXT what the hole lets it map."""
        if name in self.mapped:
            return self.mapped[name]
        return self.segment(name)['size']

    def used(self, name):
        """Bytes from a native segment's start to the end of its last section (its size when it has none)."""
        segment = self.segment(name)
        ends = [s['va'] + s['size'] - segment['va'] for s in getattr(self.native, 'sections', [])
                if s.get('segment') == name and s['size']]
        return max(ends) if ends else segment['size']

    def room(self, root_name, address):
        """Free bytes from address to the next retained segment, or to the root's end."""
        root = self.roots[root_name]
        limit = root['va'] + root['size']
        return min([limit] + [begin for begin, end in self.occupied if begin >= address]) - address

    def end(self, name):
        return self.placements[name] + self.span(name)

    def hole(self, root_name, size):
        root = self.roots[root_name]
        cursor, limit = root['va'], root['va'] + root['size']
        largest = 0
        for begin, end in sorted(self.occupied):
            if end <= cursor or begin >= limit:
                continue
            if align(cursor) + size <= begin:
                return align(cursor)
            largest = max(largest, begin - align(cursor))
            cursor = max(cursor, end)
        if align(cursor) + size <= limit:
            return align(cursor)
        largest = max(largest, limit - align(cursor))
        raise ValueError(f'No room for {size:#x} bytes in {root_name}: the largest free run is {largest:#x} bytes')

    def translate(self, address, allow_end=False):
        matches = [s for s in self.native.segments if s['va'] <= address < s['va'] + s['size']]
        if len(matches) != 1:
            raise ValueError(f'Native address has no unique segment: {address:#x}')
        segment = matches[0]
        ro = getattr(self, 'text_rodata', None)
        if ro is not None and segment['name'] == '__TEXT':
            off = address - segment['va']
            if off >= ro['split_off']:
                if address > ro['old_end'] or (address == ro['old_end'] and not allow_end):
                    raise ValueError(f'Address in discarded __TEXT padding: {address:#x}')
                return ro['va'] + (off - ro['ro_off'])
            return self.placements['__TEXT'] + off
        return self.placements[segment['name']] + address - segment['va']

    def section_address(self, ordinal, offset, new=False):
        if ordinal == 0:
            if offset > self.segment('__TEXT')['size']:
                raise ValueError('Header-relative split-segment offset is out of range')
            if new and getattr(self, 'text_rodata', None) is not None and offset >= self.text_rodata['split_off']:
                return self.translate(self.native.base + offset, allow_end=True)
            return (self.placements['__TEXT'] if new else self.native.base) + offset
        section = self.native.sections[ordinal - 1]
        if offset > section['size']:
            raise ValueError(f'Split-segment offset exceeds section {ordinal}')
        if new and section['segment'] == '__TEXT' and getattr(self, 'text_rodata', None) is not None:
            return self.translate(section['va'] + offset, allow_end=True)
        delta = self.placements[section['segment']] - self.segment(section['segment'])['va'] if new else 0
        return section['va'] + offset + delta

    def file(self, old_offset, length=1):
        matches = [s for s in self.native.segments
                   if s['filesize'] and s['fileoff'] <= old_offset
                   and old_offset + length <= s['fileoff'] + s['filesize']]
        if len(matches) != 1:
            raise ValueError(f'Native file offset has no unique segment: {old_offset:#x}')
        segment = matches[0]
        ro = getattr(self, 'text_rodata', None)
        if ro is not None and segment['name'] == '__TEXT':
            rel = old_offset - segment['fileoff']
            if rel >= ro['split_off']:
                if old_offset + length > ro['old_fileend']:
                    raise ValueError(f'File offset in discarded __TEXT padding: {old_offset:#x}')
                return ro['fileoff'] + (rel - ro['ro_off'])
            if old_offset + length > segment['fileoff'] + ro['split_off']:
                raise ValueError(f'File range straddles __TEXT header/__NATIVE_RODATA split: {old_offset:#x}')
            return self.placements['__TEXT'] - self.cache.base + rel
        return self.placements[segment['name']] - self.cache.base + old_offset - segment['fileoff']

    def validate(self):
        page_size = getattr(self, 'page_size', PAGE)
        placed = []
        for segment in self.native.segments:
            if not segment['size']:
                continue
            begin, end = self.placements[segment['name']], self.end(segment['name'])
            if begin % PAGE:
                raise ValueError('Unaligned native segment')
            if segment['name'] == '__TEXT':
                if (end - begin) % 0x1000:
                    raise ValueError('Native __TEXT mapped span is not page-aligned')
                prelink_root = self.roots.get('__PRELINK_TEXT')
                in_prelink = (prelink_root is not None and
                              prelink_root['va'] <= begin and end <= prelink_root['va'] + prelink_root['size'])
                if not in_prelink:
                    if (end - begin) % page_size:
                        raise ValueError('Native __TEXT mapped span is not page-aligned')
                    text_start_page = begin // page_size
                    text_end_page = (end + page_size - 1) // page_size
                    for b, e in self.occupied:
                        occ_start_page = b // page_size
                        occ_end_page = (e + page_size - 1) // page_size
                        if text_start_page < occ_end_page and occ_start_page < text_end_page:
                            raise ValueError('Native __TEXT shares a kernel page with a retained segment')
            if any(begin < e and b < end for b, e in self.occupied + placed):
                raise ValueError(f'Native {segment["name"]} ({begin:#x}..{end:#x}) overlaps a retained segment')
            if not any(s['va'] <= begin and end <= s['va'] + s['size'] for s in self.roots.values()):
                raise ValueError(f'Native {segment["name"]} is outside collection mappings')
            placed.append((begin, end))
        ro = getattr(self, 'text_rodata', None)
        if ro is not None:
            begin, end = ro['va'], ro['va'] + ro['size']
            if begin % PAGE or (end - begin) % PAGE:
                raise ValueError('Unaligned __NATIVE_RODATA segment')
            if any(begin < e and b < end for b, e in self.occupied + placed):
                raise ValueError(f'__NATIVE_RODATA ({begin:#x}..{end:#x}) overlaps a retained segment')
            if not any(s['va'] <= begin and end <= s['va'] + s['size'] for s in self.roots.values()):
                raise ValueError('__NATIVE_RODATA is outside collection mappings')
            placed.append((begin, end))
        ordered = sorted((s['va'], s['va'] + s['size']) for s in self.roots.values() if s['size'])
        if any(a[1] > b[0] for a, b in zip(ordered, ordered[1:])):
            raise ValueError('Root mappings overlap')
        if self.end('__LASTDATA_CONST') > min(b for b, e in self.occupied
                                            if self.roots['__DATA_CONST']['va'] <= b < self.roots['__DATA_CONST']['va'] + self.roots['__DATA_CONST']['size']):
            raise ValueError('Native constants follow retained kext constants')

    def describe(self):
        info = {s['name']: {'old': hex(s['va']), 'new': hex(self.placements[s['name']]),
                            'size': hex(self.span(s['name']))} for s in self.native.segments}
        ro = getattr(self, 'text_rodata', None)
        if ro is not None:
            info['__NATIVE_RODATA'] = {'old': hex(ro['old_va']), 'new': hex(ro['va']),
                                       'size': hex(ro['size']), 'split_off': hex(ro['split_off'])}
        return info


def relocate_original_stubs(data, layout):
    """Retarget BTI/B adapters to fixed kext addresses after moving native text.

    ld resolves B to an N_ABS symbol without emitting a split-segment record.
    The board declares each target as <stub>.original at its collection address;
    the branch displacement must be recomputed from the final native location.
    """
    from kc_image import signed
    native = layout.native
    names = {}
    for address, symbols in native.symbols().items():
        for name in symbols:
            names.setdefault(name, set()).add(address)
    result = []
    for name, target in sorted(native.absolute_symbols().items()):
        if not name.endswith('.original'):
            continue
        stubs = names.get(name[:-len('.original')], ())
        if len(stubs) != 1:
            raise ValueError(f'Absolute original target has no unique native stub: {name}')
        stub = next(iter(stubs))
        bti, branch = struct.unpack('<2I', native.read(stub, 8))
        if bti != 0xd503245f or branch & 0xfc000000 != 0x14000000:
            raise ValueError(f'Expected BTI/B original stub: {name}')
        if stub + 4 + signed(branch & 0x3ffffff, 26) * 4 != target:
            raise ValueError(f'Original stub disagrees with absolute symbol: {name}')
        owners = [owner for begin, end, owner in layout.retained_code if begin <= target < end]
        if len(owners) != 1:
            raise ValueError(f'Original target is not retained executable code: {name} -> {target:#x}; '
                             'rebuild adapters without native-slide compensation')
        source = layout.translate(stub + 4)
        displacement = target - source
        if displacement % 4 or not -(1 << 27) <= displacement < 1 << 27:
            raise ValueError(f'Original branch out of range: {name}')
        struct.pack_into('<I', data, source - layout.cache.base,
                         0x14000000 | ((displacement >> 2) & 0x3ffffff))
        result.append(dict(symbol=name[:-len('.original')], source=hex(source),
                           target=hex(target), owner=owners[0]))
    return result


def relocate_native(data, layout):
    """Apply exact linker records, retaining PAC metadata for the root chain writer."""
    from kc_image import signed
    native, base = layout.native, layout.cache.base
    fixups = native.fixups()
    pointers, counts, written = {}, Counter(), set()
    for kind, si, so, ti, to in split_references(native):
        source = layout.section_address(si, so)
        target = layout.section_address(ti, to)
        new_source = layout.section_address(si, so, True)
        new_target = layout.section_address(ti, to, True)
        width = 8 if kind in (2, 4, 13) else 4
        at = new_source - base
        original = int.from_bytes(native.read(source, width), 'little')
        if source in written:
            raise ValueError(f'Duplicate split-segment site {source:#x}')
        written.add(source)
        if kind in (2, 13):
            if source not in fixups or fixups[source][0] != target:
                raise ValueError(f'Split-segment pointer disagrees with fixup at {source:#x}')
            pointers[new_source] = (new_target,) + fixups[source][1:]
            counts['pointers'] += 1
            continue
        if kind in (3, 4):
            value = signed(original, width * 8) + (new_target-target) - (new_source-source)
            if not -(1 << (width*8-1)) <= value < 1 << (width*8-1):
                raise ValueError(f'Relative value overflow at {source:#x}')
            value &= (1 << (width*8)) - 1
        elif kind == 5:
            if original & 0x9f000000 != 0x90000000:
                raise ValueError(f'Expected ADRP at {source:#x}')
            previous = (source & ~4095) + (signed(((original >> 5) & 0x7ffff) << 2 |
                                                  ((original >> 29) & 3), 21) << 12)
            if previous != target & ~4095:
                raise ValueError(f'ADRP target disagrees with linker at {source:#x}')
            immediate = ((new_target & ~4095) - (new_source & ~4095)) >> 12
            if not -(1 << 20) <= immediate < 1 << 20:
                raise ValueError('Relocated ADRP out of range')
            value = (original & 0x9f00001f) | (((immediate >> 2) & 0x7ffff) << 5) | ((immediate & 3) << 29)
        elif kind == 6:
            if original & 0xffc00000 == 0x91000000:
                scale = 0
            elif original & 0x3b000000 == 0x39000000:
                scale = 4 if original & 0x04800000 == 0x04800000 else original >> 30
            else:
                raise ValueError(f'Expected ADD or load/store at {source:#x}')
            low = new_target & 4095
            if low % (1 << scale) or ((((original >> 10) & 4095) << scale) & 4095) != target & 4095:
                raise ValueError(f'Page offset disagrees with linker at {source:#x}')
            # Page-aligned segment moves preserve the low bits, including vector
            # loads whose scaled immediate can exceed a page.
            if (new_target - target) % PAGE:
                raise ValueError('Split-segment move must preserve page offsets')
            value = original
        elif kind == 7:
            if original & 0x7c000000 != 0x14000000 or source + signed(original & 0x3ffffff, 26)*4 != target:
                raise ValueError(f'Branch disagrees with linker at {source:#x}')
            displacement = new_target - new_source
            if displacement % 4 or not -(1 << 27) <= displacement < 1 << 27:
                raise ValueError('Relocated branch out of range')
            value = (original & 0xfc000000) | ((displacement >> 2) & 0x3ffffff)
        else:
            raise ValueError(f'Unsupported native split-segment kind {kind}')
        data[at:at + width] = value.to_bytes(width, 'little')
        counts[f'kind_{kind}'] += 1
    for site, pointer in fixups.items():
        new_site = layout.translate(site)
        if new_site not in pointers:
            pointers[new_site] = (layout.translate(pointer[0]),) + pointer[1:]
            counts['pointers_without_split_record'] += 1
    return pointers, counts
