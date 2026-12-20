"""Reject malformed linker records and verify independently relocated references."""
import struct
from types import SimpleNamespace
import unittest

from fileset_layout import (split_references, encode_uleb, relocate_native, relocate_original_stubs,
                            Layout, detect_page_size)


def records(groups):
    result = bytearray(b'\x7f') + encode_uleb(len(groups))
    for source, target, targets in groups:
        for value in (source, target, len(targets)):
            result.extend(encode_uleb(value))
        for delta, kinds in targets:
            for value in (delta, len(kinds)):
                result.extend(encode_uleb(value))
            for kind, deltas in kinds:
                for value in (kind, len(deltas), *deltas):
                    result.extend(encode_uleb(value))
    return bytes(result)


def image_fixture(blob):
    return SimpleNamespace(data=struct.pack('<4I', 0x1e, 16, 16, len(blob))+blob,
                           command=lambda _: (0, 16), sections=[{}, {}])


class SplitSegmentTests(unittest.TestCase):
    def original_stub(self, target=0x8000, moved=0x20000, branch_target=None):
        stub = 0x1000
        actual = target if branch_target is None else branch_target
        blob = struct.pack('<2I', 0xd503245f, 0x14000000 | (((actual-stub-4)//4) & 0x3ffffff))
        native = SimpleNamespace(symbols=lambda: {stub: ['_constructor']},
                                 absolute_symbols=lambda: {'_constructor.original': target,
                                                           '_metaclass': 0x9000},
                                 read=lambda a, n: blob)
        return SimpleNamespace(native=native, cache=SimpleNamespace(base=0),
                               retained_code=[(0x8000, 0x9000, 'kept.kext')],
                               translate=lambda a: moved + a - stub)

    def test_absolute_original_branch_keeps_target_when_native_text_moves(self):
        from kc_image import signed
        for moved in (0x4000, 0x20000):
            output = bytearray(0x21000)
            records = relocate_original_stubs(output, self.original_stub(moved=moved))
            word, = struct.unpack_from('<I', output, moved + 4)
            self.assertEqual(moved + 4 + signed(word & 0x3ffffff, 26) * 4, 0x8000)
            self.assertEqual(records, [dict(symbol='_constructor', source=hex(moved+4),
                                            target='0x8000', owner='kept.kext')])

    def test_original_branch_rejects_stale_compensation_or_omitted_component(self):
        with self.assertRaisesRegex(ValueError, 'not retained executable'):
            relocate_original_stubs(bytearray(0x21000), self.original_stub(target=0x7000))
        layout = self.original_stub()
        layout.retained_code = []
        with self.assertRaisesRegex(ValueError, 'not retained executable'):
            relocate_original_stubs(bytearray(0x21000), layout)

    def test_original_branch_checks_declared_target_and_branch_range(self):
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            relocate_original_stubs(bytearray(0x21000), self.original_stub(branch_target=0x8004))
        with self.assertRaisesRegex(ValueError, 'out of range'):
            relocate_original_stubs(bytearray(), self.original_stub(moved=0x9000000))

    def test_offsets_accumulate_per_target_but_reset_per_kind(self):
        blob = records([(1, 2, [(8, [(5, [4, 12]), (6, [8, 12])]),
                               (16, [(5, [32])])])])
        self.assertEqual(list(split_references(image_fixture(blob))),
                         [(5, 1, 4, 2, 8), (5, 1, 16, 2, 8),
                          (6, 1, 8, 2, 8), (6, 1, 20, 2, 8), (5, 1, 32, 2, 24)])

    def test_truncation_overflow_invalid_kind_and_section_are_rejected(self):
        valid = records([(1, 2, [(0, [(7, [0])])])])
        for blob in (valid[:-1], b'\x7f'+b'\xff'*10, b'\x01', valid+b'\x01',
                     records([(1, 3, [])]), records([(1, 2, [(0, [(14, [0])])])])):
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                list(split_references(image_fixture(blob)))

    def test_section_ordinal_distinguishes_empty_marker_from_data(self):
        layout = Layout.__new__(Layout)
        layout.native = SimpleNamespace(base=0x10000, segments=[
            dict(name='__LAST', va=0x20000, size=0),
            dict(name='__DATA', va=0x20000, size=0x4000)], sections=[
            dict(segment='__LAST', va=0x20000, size=0),
            dict(segment='__DATA', va=0x20000, size=0x100)])
        layout.placements = {'__LAST': 0x80000, '__DATA': 0xa0000}
        self.assertEqual(layout.section_address(1, 0, True), 0x80000)
        self.assertEqual(layout.section_address(2, 0, True), 0xa0000)
        self.assertEqual(layout.translate(0x20000), 0xa0000)

    def test_native_branch_relocation_checks_old_target_and_signed_range(self):
        source, target = 0x10000, 0x20000
        blob = records([(1, 2, [(0, [(7, [0])])])])
        native = image_fixture(blob)
        native.sections = [dict(va=source), dict(va=target)]
        native.fixups = lambda: {}
        word = 0x94000000 | ((target-source)//4)
        native.read = lambda a, n: struct.pack('<I', word)
        layout = SimpleNamespace(native=native, cache=SimpleNamespace(base=0),
                                 section_address=lambda i, o, new=False:
                                 ([source, target] if not new else [0x100, 0x80])[i-1]+o)
        output = bytearray(0x200)
        pointers, counts = relocate_native(output, layout)
        self.assertEqual(struct.unpack_from('<I', output, 0x100)[0], 0x97ffffe0)
        self.assertEqual(counts['kind_7'], 1)
        self.assertEqual(pointers, {})
        word ^= 1
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            relocate_native(output, layout)



class TextPlacementTests(unittest.TestCase):
    """Native __TEXT is placed by its sections and mapped as whole kernel pages below the next retained segment."""
    def layout(self, section_end, next_kext, page_size=0x1000):
        layout = object.__new__(Layout)
        layout.page_size = page_size
        layout.native = SimpleNamespace(
            segments=[{'name': '__TEXT', 'va': 0x7004000, 'size': 0x1dc000, 'fileoff': 0, 'filesize': 0x1dc000},
                      {'name': '__DATA', 'va': 0x9000000, 'size': 0x8000, 'fileoff': 0x200000, 'filesize': 0x8000}],
            sections=[{'segment': '__TEXT', 'name': '__const', 'va': 0x7005a40, 'size': 0x100},
                      {'segment': '__TEXT', 'name': '__eh_frame', 'va': 0x7004000 + section_end - 0x10, 'size': 0x10},
                      {'segment': '__DATA', 'name': '__data', 'va': 0x9000000, 'size': 0x10}])
        layout.roots = {'__PRELINK_TEXT': {'va': 0x100000, 'size': 0x400000}}
        layout.occupied = [(0x100000, 0x104000), (0x104000 + next_kext, 0x300000)]
        layout.placements, layout.mapped = {}, {}
        return layout

    def place(self, layout):
        return layout.place_text()

    def test_sections_fit_where_the_padded_segment_does_not(self):
        layout = self.layout(section_end=0x1d80a8, next_kext=0x1db750, page_size=0x1000)
        used, room = self.place(layout)
        self.assertEqual((used, room), (0x1d80a8, 0x1db750))
        self.assertEqual(layout.placements['__TEXT'], 0x104000)
        self.assertEqual(layout.span('__TEXT'), 0x1db000)          # whole 4 KiB pages, below the kext
        self.assertEqual(layout.end('__TEXT'), 0x104000 + 0x1db000)
        self.assertEqual(layout.span('__DATA'), 0x8000)            # other segments keep their size
        self.assertEqual(layout.used('__DATA'), 0x10)

    def test_16k_text_never_shares_16k_page_with_adjacent_retained_kext(self):
        # 0x1d80a8 needs 0x1dc000 of 16 KiB pages, which would overlap a kext starting at +0x1db750.
        layout = self.layout(section_end=0x1d80a8, next_kext=0x1db750, page_size=0x4000)
        used, room = self.place(layout)
        self.assertEqual(used, 0x1d80a8)
        self.assertEqual(layout.placements['__TEXT'], 0x300000)    # skips too-tight hole, places after kext
        self.assertEqual(layout.span('__TEXT'), 0x1dc000)
        # When no wider hole exists in read-only __PRELINK_TEXT, 16 KiB placement falls back to whole 4 KiB pages below the kext.
        tight = self.layout(section_end=0x1d80a8, next_kext=0x1db750, page_size=0x4000)
        tight.roots['__PRELINK_TEXT']['size'] = 0x200000
        self.place(tight)
        self.assertEqual(tight.placements['__TEXT'], 0x104000)
        self.assertEqual(tight.span('__TEXT'), 0x1db000)
        # If even whole 4 KiB pages below the next kext cannot hold all sections,
        # split placement keeps the Mach-O header in __PRELINK_TEXT and defers RO sections.
        too_tight = self.layout(section_end=0x1db200, next_kext=0x1db750, page_size=0x4000)
        too_tight.roots['__PRELINK_TEXT']['size'] = 0x200000
        too_tight.cache = SimpleNamespace(base=0x0)
        too_tight.cursor = 0x500000
        self.place(too_tight)
        self.assertEqual(too_tight.placements['__TEXT'], 0x104000)
        self.assertEqual(too_tight.span('__TEXT'), 0x4000)
        self.assertIsNotNone(too_tight.text_rodata)
        too_tight.finalize_text_rodata(too_tight.cache)
        ro = too_tight.text_rodata
        self.assertEqual(too_tight.roots['__NATIVE_RODATA']['maxprot'], 1)
        self.assertEqual(too_tight.roots['__NATIVE_RODATA']['initprot'], 1)
        self.assertEqual(too_tight.translate(0x7004000), 0x104000)
        # Page-offset invariance for relocated __TEXT sections (mod 0x4000 == 0).
        self.assertEqual((too_tight.translate(0x7005a40) - 0x7005a40) % 0x4000, 0)
        self.assertEqual(too_tight.section_address(1, 0, True), too_tight.translate(0x7005a40))
        self.assertEqual(too_tight.file(0x1a40, 0x100), ro['fileoff'] + 0x1a40)
        self.assertEqual(too_tight.file(0x0, 0x100), 0x104000)
        with self.assertRaisesRegex(ValueError, 'straddles'):
            too_tight.file(0x1a00, 0x100)
        with self.assertRaisesRegex(ValueError, 'discarded'):
            too_tight.translate(0x7004000 + 0x1db200)
        self.assertEqual(too_tight.section_address(2, 0x10, True), too_tight.translate(0x7004000 + 0x1db200, allow_end=True))
        # When sections fit in whole 16 KiB pages below the next kext, span rounds down to 16 KiB.
        fits = self.layout(section_end=0x1d70a8, next_kext=0x1db750, page_size=0x4000)
        self.place(fits)
        self.assertEqual(fits.placements['__TEXT'], 0x104000)
        self.assertEqual(fits.span('__TEXT'), 0x1d8000)
        self.assertLess((fits.end('__TEXT') - 1) // 0x4000, (0x104000 + 0x1db750) // 0x4000)

    def test_detect_page_size_infers_4k_and_16k_from_headers(self):
        seg16 = SimpleNamespace(segments=[{'name': '__TEXT', 'va': 0x7004000, 'size': 0x10000}])
        seg4 = SimpleNamespace(segments=[{'name': '__TEXT', 'va': 0x7004000, 'size': 0x5000}])
        self.assertEqual(detect_page_size(None, seg16), 0x4000)
        self.assertEqual(detect_page_size(None, seg4), 0x1000)
        # Chained fixups table takes precedence over segment alignment.
        blob = bytearray(0x100)
        struct.pack_into('<II', blob, 8, 32, 64)                   # LC_DYLD_CHAINED_FIXUPS dataoff=32
        struct.pack_into('<7I', blob, 32, 0, 28, 28, 28, 0, 1, 0)  # starts_offset=28 -> table=60
        struct.pack_into('<2I', blob, 60, 1, 8)                    # 1 segment, rel=8 -> entry=68
        struct.pack_into('<IHHQIH', blob, 68, 24, 0x4000, 8, 0, 0, 1)
        fixup16 = SimpleNamespace(data=bytes(blob), command=lambda c: (0, 16) if c == 0x80000034 else None,
                                  segments=seg4.segments)
        self.assertEqual(detect_page_size(None, fixup16), 0x4000)
        struct.pack_into('<IHHQIH', blob, 68, 24, 0x1000, 8, 0, 0, 1)
        fixup4 = SimpleNamespace(data=bytes(blob), command=lambda c: (0, 16) if c == 0x80000034 else None,
                                 segments=seg16.segments)
        self.assertEqual(detect_page_size(None, fixup4), 0x1000)

    def test_a_segment_with_room_keeps_its_linked_size(self):
        layout = self.layout(section_end=0x1d80a8, next_kext=0x1e0000)
        self.place(layout)
        self.assertEqual(layout.span('__TEXT'), 0x1dc000)

    def test_sections_past_the_free_run_are_refused(self):
        layout = self.layout(section_end=0x1db800, next_kext=0x1db750)
        layout.roots['__PRELINK_TEXT']['size'] = 0x200000   # nothing free after the retained kext
        with self.assertRaisesRegex(ValueError, 'No room'):
            layout.hole('__PRELINK_TEXT', layout.used('__TEXT'))

    def test_place_data_uses_later_hole_or_defers_when_root_data_is_tight(self):
        layout = object.__new__(Layout)
        layout.native = SimpleNamespace(
            segments=[{'name': '__DATA', 'va': 0x9000000, 'size': 0x40000, 'fileoff': 0, 'filesize': 0x40000}],
            sections=[])
        layout.roots = {'__DATA': {'va': 0x500000, 'size': 0x100000}}
        # Original kernel slot [0x500000..0x530000) is smaller than 0x40000, but [0x540000..0x600000) is free.
        layout.occupied = [(0x530000, 0x540000)]
        layout.placements, layout.mapped = {}, {}
        self.assertFalse(layout.place_data())
        self.assertEqual(layout.placements['__DATA'], 0x540000)
        # When no hole in root __DATA fits, place_data defers to a dedicated RW root segment.
        layout.occupied = [(0x530000, 0x5d0000)]
        layout.placements = {}
        self.assertTrue(layout.place_data())
        self.assertNotIn('__DATA', layout.placements)

    def test_place_text_split_refuses_executable_sections_and_tiny_header_hole(self):
        layout = self.layout(section_end=0x1db200, next_kext=0x1db750, page_size=0x4000)
        layout.roots['__PRELINK_TEXT']['size'] = 0x200000
        layout.native.sections[0]['flags'] = 0x80000000  # S_ATTR_PURE_INSTRUCTIONS
        with self.assertRaisesRegex(ValueError, 'executable'):
            self.place(layout)
        unaligned = self.layout(section_end=0x1dd000, next_kext=0x1db750, page_size=0x4000)
        unaligned.roots['__PRELINK_TEXT']['size'] = 0x200000
        unaligned.native.segments[0]['va'] = 0x7005000  # not 16 KiB aligned
        with self.assertRaisesRegex(ValueError, 'aligned'):
            self.place(unaligned)
        tiny = self.layout(section_end=0x1db200, next_kext=0x1000, page_size=0x4000)
        tiny.roots['__PRELINK_TEXT']['size'] = 0x5000
        with self.assertRaisesRegex(ValueError, 'No room'):
            self.place(tiny)

    def test_place_text_split_preserves_header_and_rodata_bytes(self):
        from fileset_segmented import SegmentedEmit
        hdr = bytearray(0x2000)
        struct.pack_into('<I', hdr, 20, 0x1000)  # sizeofcmds = 0x1000 -> header_end = 0x1020
        native_data = bytearray(0x1dc000)
        native_data[:0x2000] = hdr
        native_data[0x1a40:0x1b40] = b'A' * 0x100
        native_data[0x1db1f0:0x1db200] = b'Z' * 0x10
        layout = self.layout(section_end=0x1db200, next_kext=0x1db750, page_size=0x4000)
        layout.roots['__PRELINK_TEXT']['size'] = 0x200000
        layout.roots['__PRELINK_INFO'] = {'va': 0x500000, 'size': 0x4000, 'fileoff': 0, 'filesize': 0x4000}
        layout.native.data = bytes(native_data)
        layout.cache = SimpleNamespace(base=0x0, data=bytes(0x510000))
        layout.cursor = 0x510000
        self.place(layout)
        layout.finalize_text_rodata(layout.cache)
        layout.placements['__DATA'] = 0x504000
        layout.size = layout.cursor
        # Mimic place_kernel copy logic for split __TEXT.
        out = bytearray(layout.size)
        ro = layout.text_rodata
        hdr_at = layout.placements['__TEXT']
        hdr_len = min(ro['header_end'], layout.segment('__TEXT')['filesize'], layout.span('__TEXT'))
        out[hdr_at:hdr_at + hdr_len] = native_data[:hdr_len]
        ro_at = ro['fileoff']
        dst = ro_at + ro['copy_off']
        out[dst:dst + ro['copy_len']] = native_data[ro['old_fileoff']:ro['old_fileoff'] + ro['copy_len']]
        # Header copied intact; no duplicate header inside __NATIVE_RODATA; RO sections copied intact.
        self.assertEqual(struct.unpack_from('<I', out, hdr_at + 20)[0], 0x1000)
        self.assertEqual(out[ro_at:ro_at + 0x1a40], bytes(0x1a40))
        self.assertEqual(out[ro_at + 0x1a40:ro_at + 0x1b40], b'A' * 0x100)
        self.assertEqual(out[ro_at + 0x1db1f0:ro_at + 0x1db200], b'Z' * 0x10)
        # Validate passes with __NATIVE_RODATA present.
        layout.roots['__DATA_CONST'] = {'va': 0x400000, 'size': 0x100000, 'fileoff': 0x400000, 'filesize': 0x100000}
        layout.roots['__DATA'] = {'va': 0x504000, 'size': 0x8000, 'fileoff': 0x504000, 'filesize': 0x8000}
        layout.placements['__LASTDATA_CONST'] = 0x400000
        layout.mapped['__LASTDATA_CONST'] = 0
        layout.occupied.append((0x480000, 0x490000))
        layout.validate()
        self.assertIn('__NATIVE_RODATA', layout.describe())
        self.assertTrue(hasattr(SegmentedEmit, 'place_kernel'))

    def test_patch_entry_header_moves_split_text_sections_into_native_rodata(self):
        from fileset_segmented import SegmentedEmit
        # Build a minimal native Mach-O header with __TEXT (1 section), __TEXT_EXEC (__text), and __DATA.
        ro_sec = struct.pack('<16s16sQQIIIIIIII', b'__const'.ljust(16, b'\0'), b'__TEXT'.ljust(16, b'\0'),
                             0x1a40, 0x100, 0x1a40, 2, 0, 0, 0, 0, 0, 0)
        text_cmd = struct.pack('<II16sQQQQIIII', 0x19, 72 + 80, b'__TEXT'.ljust(16, b'\0'),
                               0x0, 0x4000, 0x0, 0x4000, 5, 5, 1, 0) + ro_sec
        code_sec = struct.pack('<16s16sQQIIIIIIII', b'__text'.ljust(16, b'\0'), b'__TEXT_EXEC'.ljust(16, b'\0'),
                               0x4000, 0x100, 0x4000, 2, 0, 0, 0x80000400, 0, 0, 0)
        exec_cmd = struct.pack('<II16sQQQQIIII', 0x19, 72 + 80, b'__TEXT_EXEC'.ljust(16, b'\0'),
                               0x4000, 0x4000, 0x4000, 0x4000, 5, 5, 1, 0) + code_sec
        seal_sec = struct.pack('<16s16sQQIIIIIIII', b'__fips_hmacs'.ljust(16, b'\0'), b'__DATA'.ljust(16, b'\0'),
                               0x8000, 0x20, 0x8000, 0, 0, 0, 0, 0, 0, 0)
        data_cmd = struct.pack('<II16sQQQQIIII', 0x19, 72 + 80, b'__DATA'.ljust(16, b'\0'),
                               0x8000, 0x4000, 0x8000, 0x4000, 3, 3, 1, 0) + seal_sec
        cmds = text_cmd + exec_cmd + data_cmd
        native_data = bytearray(0xc000)
        struct.pack_into('<8I', native_data, 0, 0xfeedfacf, 0x100000c, 0, 2, 3, len(cmds), 0, 0)
        native_data[32:32 + len(cmds)] = cmds

        emitter = object.__new__(SegmentedEmit)
        emitter.cache = SimpleNamespace(base=0)
        emitter.fileoff = 0x1000
        emitter.data = bytearray(0x20000)
        emitter.report = {}
        emitter.native = SimpleNamespace(
            data=bytes(native_data),
            commands=[(0x19, 32, len(text_cmd)), (0x19, 32 + len(text_cmd), len(exec_cmd)),
                      (0x19, 32 + len(text_cmd) + len(exec_cmd), len(data_cmd))],
            sections=[
                {'segment': '__TEXT', 'name': '__const', 'va': 0x1a40, 'size': 0x100},
                {'segment': '__TEXT_EXEC', 'name': '__text', 'va': 0x4000, 'size': 0x100},
                {'segment': '__DATA', 'name': '__fips_hmacs', 'va': 0x8000, 'size': 0x20},
            ],
        )
        ro = {'va': 0x10000, 'size': 0x4000, 'fileoff': 0x10000, 'filesize': 0x4000, 'split_off': 0x1a40}
        segs = {
            '__TEXT': {'name': '__TEXT', 'va': 0x0, 'size': 0x4000, 'fileoff': 0x0, 'filesize': 0x4000},
            '__TEXT_EXEC': {'name': '__TEXT_EXEC', 'va': 0x4000, 'size': 0x4000, 'fileoff': 0x4000, 'filesize': 0x4000},
            '__DATA': {'name': '__DATA', 'va': 0x8000, 'size': 0x4000, 'fileoff': 0x8000, 'filesize': 0x4000},
        }
        emitter.layout = SimpleNamespace(
            text_rodata=ro,
            placements={'__TEXT': 0x1000, '__TEXT_EXEC': 0x6000, '__DATA': 0xa000},
            segment=lambda n: segs[n],
            span=lambda n: 0x4000,
            section_address=lambda idx, off, is_sym: {1: 0x11a40, 2: 0x6000, 3: 0xa000}[idx] + off,
            file=lambda off, sz=0: {0x1a40: 0x11a40, 0x4000: 0x6000, 0x8000: 0xa000}[off],
            translate=lambda va: {0x4000: 0x6000, 0x8000: 0xa000}[va],
        )
        emitter.patch_entry_header()
        ncmds, szcmds = struct.unpack_from('<II', emitter.data, emitter.fileoff + 16)
        self.assertEqual(ncmds, 4)
        self.assertEqual(szcmds, len(cmds) + 72)
        parsed = []
        off = emitter.fileoff + 32
        for _ in range(ncmds):
            _, csz = struct.unpack_from('<2I', emitter.data, off)
            sname = emitter.data[off + 8:off + 24].rstrip(b'\0').decode()
            nsects, = struct.unpack_from('<I', emitter.data, off + 64)
            parsed.append((sname, nsects, struct.unpack_from('<4Q', emitter.data, off + 24)))
            off += csz
        self.assertEqual(parsed[0][0:2], ('__TEXT', 0))
        self.assertEqual(parsed[1][0:2], ('__NATIVE_RODATA', 1))
        self.assertEqual(parsed[1][2], (0x10000, 0x4000, 0x10000, 0x4000))
        self.assertEqual(parsed[2][0:2], ('__TEXT_EXEC', 1))
        self.assertEqual(parsed[3][0:2], ('__DATA', 1))

if __name__ == '__main__':
    unittest.main()
