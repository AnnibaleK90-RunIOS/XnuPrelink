"""Require table identity and the full PAC layout before matching virtual methods."""
from types import SimpleNamespace
import struct
import unittest

from fileset_match import Matcher
from kc_image import scan


def side(base, targets, diversities, *, extra=()):
    fixups = {base + 16 + 8 * i: (target, 1, 0, diversity, 1)
              for i, (target, diversity) in enumerate(zip(targets, diversities))}
    for other in extra:
        fixups.update({other + 16 + 8 * i: value for i, value in enumerate(fixups.values())})
    def read(address, length):
        if address in (base, *extra) and length == 16:
            return bytes(16)
        raise ValueError('not backed')
    return SimpleNamespace(fixups=fixups, image=SimpleNamespace(read=read),
                           symbol_names={base: ['__ZTV7Example']},
                           in_exec=lambda address: address in targets,
                           in_mapped=lambda address: base <= address < base + 0x800)


class VtableMatchingTests(unittest.TestCase):
    def test_named_table_matches_slots_with_duplicate_global_discriminators(self):
        matcher = Matcher(side(0x1000, [0x9000, 0x9010], [5, 6]),
                          side(0x2000, [0xa000, 0xa010], [5, 6]))
        self.assertEqual(matcher.anchor_vtables({0x1000: (0x2000, 'refs')}), 2)
        self.assertEqual(matcher.pairs, {0x9000: 0xa000, 0x9010: 0xa010})
        self.assertEqual(matcher.anchor_vtables({0x1000: (0x2000, 'refs')}), 0)

    def test_matching_prefix_does_not_accept_changed_slot_or_extent(self):
        for targets, diversities in (([0xa000, 0xa010], [5, 7]),
                                     ([0xa000, 0xa010, 0xa020], [5, 6, 7])):
            matcher = Matcher(side(0x1000, [0x9000, 0x9010], [5, 6]),
                              side(0x2000, targets, diversities))
            self.assertEqual(matcher.anchor_vtables({0x1000: (0x2000, 'refs')}), 0)
            self.assertFalse(matcher.pairs)

    def test_table_location_requires_two_distinct_methods(self):
        matcher = Matcher(side(0x1000, [0x9000, 0x9010], [5, 6]),
                          side(0x2000, [0xa000, 0xa010], [5, 6]))
        known = {}
        matcher.bind(0x9000, 0xa000, 'shape')
        self.assertEqual(matcher.pair_vtables(known), 0)
        matcher.bind(0x9010, 0xa010, 'shape')
        self.assertEqual(matcher.pair_vtables(known), 1)
        self.assertEqual(known, {0x1000: (0x2000, 'vtable-layout')})

    def test_shared_inherited_methods_do_not_choose_between_identical_tables(self):
        matcher = Matcher(side(0x1000, [0x9000, 0x9010], [5, 6], extra=(0x1100,)),
                          side(0x2000, [0xa000, 0xa010], [5, 6]))
        matcher.bind(0x9000, 0xa000, 'shape')
        matcher.bind(0x9010, 0xa010, 'shape')
        self.assertEqual(matcher.pair_vtables({}), 0)


class KallocTypeIdentityTests(unittest.TestCase):
    @staticmethod
    def make_side(base, identities):
        memory, fixups = {}, {}
        for index, (name, summary, flags, size) in enumerate(identities):
            address = base + index * 64
            name_at, summary_at = base + 0x1000 + index * 0x200, base + 0x1100 + index * 0x200
            record = bytearray(64)
            struct.pack_into('<II', record, 0x28, flags, size)
            memory[address] = bytes(record)
            memory[name_at], memory[summary_at] = name.encode() + b'\0', summary + b'\0'
            fixups[address + 0x10] = (name_at, 0, None, None, None)
            fixups[address + 0x20] = (summary_at, 0, None, None, None)
        def read(address, length):
            for start, data in memory.items():
                if start <= address and address + length <= start + len(data):
                    return data[address-start:address-start+length]
            raise ValueError('not backed')
        image = SimpleNamespace(sections=[{'segment': '__DATA_CONST', 'name': '__kalloc_type',
                                           'va': base, 'size': len(identities) * 64}],
                                read=read, cstring=lambda address: memory.get(address, b'\0').split(b'\0')[0].decode())
        return SimpleNamespace(image=image, fixups=fixups)

    def test_same_complete_type_identity_names_the_native_view(self):
        identity = ('site.lck_attr_t', b'', 0x6a, 4)
        matcher = Matcher(self.make_side(0x1000, [identity]), self.make_side(0x8000, [identity]))
        known = {}
        self.assertEqual(matcher.anchor_kalloc_types(known), 1)
        self.assertEqual(known, {0x1000: (0x8000, 'kalloc-type')})

    def test_changed_size_pointer_summary_or_flags_cannot_supply_an_identity(self):
        original = ('site.example', b'11122', 0x6a, 40)
        for changed in (('site.example', b'11122', 0x6a, 48),
                        ('site.example', b'11222', 0x6a, 40),
                        ('site.example', b'11122', 0x7a, 40)):
            matcher = Matcher(self.make_side(0x1000, [original]), self.make_side(0x8000, [changed]))
            self.assertEqual(matcher.anchor_kalloc_types({}), 0)

    def test_duplicate_allocation_sites_remain_ambiguous_after_one_is_known(self):
        identity = ('site.example', b'12', 0x6a, 16)
        for left, right in (([identity, identity], [identity]), ([identity], [identity, identity])):
            matcher = Matcher(self.make_side(0x1000, left), self.make_side(0x8000, right))
            known = {0x1040: (0x8040, 'reviewed')}
            self.assertEqual(matcher.anchor_kalloc_types(known), 0)
            self.assertNotIn(0x1000, known)

    def test_missing_name_or_summary_fixup_cannot_anchor_a_view(self):
        identity = ('site.example', b'12', 0x6a, 16)
        for offset in (0x10, 0x20):
            original = self.make_side(0x1000, [identity])
            del original.fixups[0x1000 + offset]
            matcher = Matcher(original, self.make_side(0x8000, [identity]))
            self.assertEqual(matcher.anchor_kalloc_types({}), 0)


class VtableConstructorAddressTests(unittest.TestCase):
    @staticmethod
    def make_inputs(extra_constructor=False):
        # The small inlined constructor stores retainCount=1 and a PAC-signed vptr.
        words = [0x52800028, 0xb9000808, 0xf2f9b431, 0xdac10a30, 0xf9000010, 0xd65f03c0]
        code = struct.pack('<6I', *words)
        original = SimpleNamespace(functions={0x1000: {'calls': [], 'refs': [(8, 0x5000)],
                                                      'length': 6, 'end': 0x1018}},
                                   checked_functions={0x1000: {'digest': 'complete-ctor', 'length': 6}},
                                   image=SimpleNamespace(read=lambda unused, size: code[:size]))
        named = {'__ZN7ExampleC2EPK11OSMetaClass': 0x2000}
        if extra_constructor:
            named['__ZN7ExampleC2Ev'] = 0x2100
        native = SimpleNamespace(symbol_names={0x8000: ['__ZTV7Example']}, named_functions=named)
        return Matcher(original, native)

    def test_header_and_address_point_operands_name_the_same_constructor(self):
        for target in (0x8000, 0x8010):
            matcher = self.make_inputs()
            self.assertEqual(matcher.pair_vtable_ctors({0x5000: (target, 'reference-vtable')}), 1)
            self.assertEqual(matcher.pairs, {0x1000: 0x2000})

    def test_unknown_table_and_ambiguous_constructor_are_refused(self):
        self.assertEqual(self.make_inputs().pair_vtable_ctors({0x5000: (0x9010, 'refs')}), 0)
        self.assertEqual(self.make_inputs(extra_constructor=True).pair_vtable_ctors(
            {0x5000: (0x8010, 'reference-vtable')}), 0)

    def test_identical_inlined_constructor_entries_can_share_the_named_native_c2(self):
        matcher = self.make_inputs()
        matcher.original.functions[0x1100] = {**matcher.original.functions[0x1000], 'end': 0x1118}
        matcher.original.checked_functions[0x1100] = {'digest': 'complete-ctor', 'length': 6}
        self.assertEqual(matcher.pair_vtable_ctors({0x5000: (0x8010, 'reference-vtable')}), 2)
        self.assertEqual(matcher.pairs, {0x1000: 0x2000, 0x1100: 0x2000})

    def test_different_inlined_constructor_bodies_cannot_be_aliased(self):
        matcher = self.make_inputs()
        matcher.original.functions[0x1100] = {**matcher.original.functions[0x1000], 'end': 0x1118}
        matcher.original.checked_functions[0x1100] = {'digest': 'changed-body', 'length': 6}
        self.assertEqual(matcher.pair_vtable_ctors({0x5000: (0x8010, 'reference-vtable')}), 0)
        self.assertFalse(matcher.pairs)


class CheckedAliasTests(unittest.TestCase):
    @staticmethod
    def make_side(starts, data, callee, strings=None):
        functions = {at: {'digest': 'same-whole-body', 'length': 4, 'end': at+16,
                          'refs': [(0, data)], 'calls': [(4, callee)]} for at in starts}
        return SimpleNamespace(functions=functions, checked_functions=functions,
                               symbol_names={at: ['function_'+hex(at)] for at in starts},
                               image=SimpleNamespace(cstring=lambda at: (strings or {}).get(at)))

    def test_duplicate_originals_can_share_an_already_proven_complete_function(self):
        matcher = Matcher(self.make_side([0x1000, 0x1100], 0x8000, 0x3000),
                          self.make_side([0x2000], 0x9000, 0x4000))
        matcher.pairs[0x3000] = 0x4000
        matcher.reverse[0x4000] = 0x3000
        matcher.bind(0x1000, 0x2000, 'shape')
        self.assertEqual(matcher.pair_checked_aliases({0x8000: (0x9000, 'reviewed')}), 1)
        self.assertEqual(matcher.pairs[0x1100], 0x2000)

    def test_unknown_or_changed_data_and_calls_do_not_create_an_alias(self):
        for data, callee, known in ((0x9000, 0x4000, {}),
                                    (0x9010, 0x4000, {0x8000: (0x9000, 'reviewed')}),
                                    (0x9000, 0x4010, {0x8000: (0x9000, 'reviewed')})):
            matcher = Matcher(self.make_side([0x1000], 0x8000, 0x3000),
                              self.make_side([0x2000], data, callee))
            matcher.pairs[0x3000] = 0x4000
            with self.subTest(data=data, callee=callee, known=known):
                self.assertEqual(matcher.pair_checked_aliases(known), 0)
                self.assertNotIn(0x1000, matcher.pairs)

    def test_distinct_literal_addresses_do_not_choose_between_native_functions(self):
        original = self.make_side([0x1000], 0x8000, 0x3000, {0x8000: 'same literal'})
        native = self.make_side([0x2000, 0x2100], 0x9000, 0x4000,
                                {0x9000: 'same literal', 0x9010: 'same literal'})
        native.functions[0x2100]['refs'] = [(0, 0x9010)]
        matcher = Matcher(original, native)
        matcher.pairs[0x3000] = 0x4000
        self.assertEqual(matcher.pair_checked_aliases({}), 0)
        self.assertNotIn(0x1000, matcher.pairs)

    def test_an_internal_loop_cannot_become_an_external_branch(self):
        matcher = Matcher(self.make_side([0x1000], 0x8000, 0x1000),
                          self.make_side([0x2000], 0x9000, 0x4000))
        self.assertEqual(matcher.pair_checked_aliases({0x8000: (0x9000, 'reviewed')}), 0)


class AddressProvenanceTests(unittest.TestCase):
    def references(self, *words):
        return scan(struct.pack('<' + 'I' * len(words), *words), 0x1234000)[1]

    def test_unrelated_move_and_system_read_keep_the_adrp_base(self):
        for middle in (0x52800022, 0xd538d082):  # MOV w2,#1; MRS x2,TPIDR_EL1
            self.assertEqual(self.references(0x90000009, middle, 0x91048d20),
                             [(0x1234008, 0x1234123, 'add')])

    def test_overwriting_or_narrowing_the_base_loses_provenance(self):
        for middle in (0xd2800029, 0xd538d089):  # MOV x9,#1; MRS x9,TPIDR_EL1
            self.assertFalse(self.references(0x90000009, middle, 0x91048d20))
        self.assertFalse(self.references(0x90000009, 0x2a0903ea, 0x91048d40))

    def test_full_width_register_copy_carries_the_same_page(self):
        self.assertEqual(self.references(0x90000009, 0xaa0903ea, 0x91048d40),
                         [(0x1234008, 0x1234123, 'add')])

    def test_zero_register_and_call_do_not_supply_a_page(self):
        self.assertFalse(self.references(0x9000001f, 0x91048fe0))
        self.assertFalse(self.references(0x90000009, 0xd63f0100, 0x91048d20))


class ReferenceTableTests(unittest.TestCase):
    def make_inputs(self, changed=False):
        original = side(0x1000, [0x9000, 0x9010], [5, 6])
        native = side(0x2000, [0xa000, 0xa010], [5, 7 if changed else 6])
        reference = side(0x3000, [0xb000, 0xb010], [5, 6])
        for current in (original, native, reference):
            current.section_of = lambda address: '__DATA_CONST,__const'
        native.symbol_names = {0x2000: ['__ZTV7Example']}
        reference.symbol_names = {0x3000: ['__ZTV7Example']}
        reference.name_at = lambda address: ('__ZTV7Example', address - 0x3000)
        pairing = {'data': {'0x1000': {'native': '0x3000', 'how': 'vtable-layout'}}}
        return Matcher(original, native), reference, pairing

    def test_identified_reference_table_transfers_complete_slot_identity(self):
        matcher, reference, pairing = self.make_inputs()
        known = {}
        self.assertEqual(matcher.reference_data(reference, pairing, {0x1000}, known, allow_offsets=False), 1)
        self.assertEqual(known[0x1000], (0x2000, 'reference-vtable'))
        self.assertEqual(matcher.anchor_vtables(known), 2)
        self.assertEqual(matcher.pairs, {0x9000: 0xa000, 0x9010: 0xa010})

    def test_changed_native_pac_layout_refuses_table_transfer(self):
        matcher, reference, pairing = self.make_inputs(changed=True)
        known = {}
        self.assertEqual(matcher.reference_data(reference, pairing, {0x1000}, known), 0)
        self.assertFalse(known)

    def test_conservative_reference_does_not_infer_a_neighbor_object(self):
        matcher, reference, pairing = self.make_inputs()
        matcher.native.symbol_names[0x2020] = ['_neighbor']
        reference.name_at = lambda address: ('_neighbor', 0)
        reference.symbol_names[0x3020] = ['_neighbor']
        self.assertEqual(matcher.reference_data(reference, pairing, {0x1020}, {}, allow_offsets=False), 0)


if __name__ == '__main__':
    unittest.main()

class FunctionMatchingTests(unittest.TestCase):
    def make_side(self, functions, names=None):
        from collections import defaultdict
        return SimpleNamespace(functions=functions, symbol_names=names or {},
                               string_owners={}, named_functions={}, callees=defaultdict(set))

    def test_unique_shape_means_unique_across_all_functions(self):
        fn = {'digest': 'same', 'length': 4}
        matcher = Matcher(self.make_side({1: fn, 2: fn}), self.make_side({10: fn, 20: fn}))
        matcher.bind(1, 10, 'vtable')
        self.assertEqual(matcher.anchor_shapes(), 0)
        self.assertNotIn(2, matcher.pairs)

    def test_cold_string_anchors_parent_and_cannot_bind_nonmatching_body(self):
        a = self.make_side({1: {'digest': 'body', 'length': 50}})
        b = self.make_side({10: {'digest': 'parent', 'length': 45}, 20: {'digest': 'panic', 'length': 8}},
                           {10: ['_example'], 20: ['_example.cold.1']})
        a.string_owners = {'unique panic': {1}}
        b.string_owners = {'unique panic': {20}}
        b.named_functions = {'_example': 10, '_example.cold.1': 20}
        b.callees[10].add(20)
        matcher = Matcher(a, b)
        self.assertFalse(matcher.bind(1, 20, 'calls'))
        self.assertEqual(matcher.anchor_strings(), 1)
        self.assertEqual(matcher.pairs, {1: 10})

    def test_adrp_provenance_ends_at_register_overwrite(self):
        import struct
        from kc_image import scan
        # adrp x8, page; ldr x8, [x8,#16]; ldr x0,[x8,#24].
        code = struct.pack('<3I', 0x90000008, 0xf9400908, 0xf9400d00)
        self.assertEqual(scan(code, 0x10000)[1], [(0x10004, 0x10010, 'ldst')])
        # mov x8,x0 between the page and the load invalidates it as well.
        code = struct.pack('<3I', 0x90000008, 0xaa0003e8, 0xf9400d00)
        self.assertEqual(scan(code, 0x10000)[1], [])

    def test_internal_branch_geometry_is_not_erased_from_function_shape(self):
        import struct
        from kc_image import scan
        first = struct.pack('<3I', 0x14000001, 0xd503201f, 0xd65f03c0)
        second = struct.pack('<3I', 0x14000002, 0xd503201f, 0xd65f03c0)
        self.assertNotEqual(scan(first, 0x10000)[2], scan(second, 0x20000)[2])

    def test_repeated_local_symbol_names_remain_distinct_graph_nodes(self):
        matcher = Matcher(self.make_side({}), self.make_side({}, {10: ['_helper'],20: ['_helper']}))
        self.assertNotEqual(matcher.canon(10),matcher.canon(20))

    def test_reference_transfers_code_identity_to_actual_native_symbol(self):
        original = self.make_side({1: {'digest':'a'}})
        native = self.make_side({20: {'digest':'b'}})
        native.named_functions = {'_named_api':20}
        reference = SimpleNamespace(symbol_names={10:['_named_api']},named_functions={'_named_api':10})
        matcher = Matcher(original,native)
        pairing = {'functions':{'0x1':{'native':'0xa','how':'pac-checked-shape'}}}
        self.assertEqual(matcher.anchor_reference(reference,pairing),1)
        self.assertEqual(matcher.pairs,{1:20})

    def test_reference_rejects_weak_guesses_and_split_aliases(self):
        original,native = self.make_side({1:{}}),self.make_side({20:{},30:{}})
        native.named_functions = {'_api':20,'_alias':30}
        reference = SimpleNamespace(symbol_names={10:['_api','_alias']},
                                    named_functions={'_api':10,'_alias':10})
        for how in ('calls','string','pac-checked-shape'):
            matcher=Matcher(original,native)
            pairing={'functions':{'0x1':{'native':'0xa','how':how}}}
            self.assertEqual(matcher.anchor_reference(reference,pairing),0)

    def test_reference_does_not_transfer_compiler_generated_names(self):
        original,native = self.make_side({1:{}}),self.make_side({20:{}})
        native.named_functions = {'_OUTLINED_FUNCTION_0':20}
        reference = SimpleNamespace(symbol_names={10:['_OUTLINED_FUNCTION_0']},
                                    named_functions={'_OUTLINED_FUNCTION_0':10})
        matcher = Matcher(original,native)
        self.assertEqual(matcher.anchor_reference(reference, {'functions':{
            '0x1':{'native':'0xa','how':'pac-checked-shape'}}}),0)

class MetaclassIdentityTests(unittest.TestCase):
    def make_matcher(self):
        a = side(0x1000,[0x9000,0x9010],[5,6])
        b = side(0x2000,[0xa000,0xa010],[5,6])
        a.functions = {0x9010: {'digest':'getter','refs':[(8,0x3000)]}}
        b.functions = {0xa010: {'digest':'getter','refs':[(8,0x4000)]}}
        b.symbol_names.update({0xa010:['__ZNK7Example12getMetaClassEv'],
                               0x4000:['__ZN7Example10gMetaClassE']})
        matcher = Matcher(a,b)
        matcher.bind(0x9010,0xa010,'reference-shape')
        return matcher

    def test_class_specific_getter_identifies_table_without_generic_method_anchors(self):
        matcher = self.make_matcher()
        known = {0x3000:(0x4000,'refs')}
        self.assertEqual(matcher.pair_metaclass_vtables(known),1)
        self.assertEqual(known[0x1000],(0x2000,'metaclass-vtable'))

    def test_getter_requires_matching_metaobject_and_complete_pac_layout(self):
        matcher = self.make_matcher()
        self.assertEqual(matcher.pair_metaclass_vtables({0x3000:(0x4010,'refs')}),0)
        matcher.native.fixups[0x2010] = (0xa000,1,0,7,1)
        self.assertEqual(matcher.pair_metaclass_vtables({0x3000:(0x4000,'refs')}),0)

    def test_identified_table_corrects_weak_string_identity(self):
        matcher = self.make_matcher()
        matcher.bind(0x9000,0xb000,'string')
        matcher.anchor_vtables({0x1000:(0x2000,'metaclass-vtable')})
        self.assertEqual(matcher.pairs[0x9000],0xa000)
        self.assertNotIn(0xb000,matcher.reverse)
        self.assertEqual(matcher.conflicts[-1]['kind'],'vtable-correction')


class StructuralIdentityTests(unittest.TestCase):
    def test_vnodeop_desc_anchors_by_vdesc_name_at_offset_8(self):
        def make_side(desc_va, str_va, name):
            image = SimpleNamespace(cstring=lambda a: name if a == str_va else None)
            return SimpleNamespace(image=image, fixups={desc_va + 8: (str_va, 0, None, None, None)},
                                   in_exec=lambda a: False)
        matcher = Matcher(make_side(0x1000, 0x5000, 'vnop_read'), make_side(0x2000, 0x6000, 'vnop_read'))
        known = {}
        self.assertEqual(matcher.anchor_vnodeop_descs(known), 1)
        self.assertEqual(known[0x1000], (0x2000, 'vnodeop-desc'))

    def test_readonly_metaclass_slot_disambiguates_superclass_aliases(self):
        orig = SimpleNamespace(fixups={0x3000: (0x4000, 0, None, None, None)},
                               in_exec=lambda a: False, section_of=lambda a: '__DATA_CONST,__const')
        nat = SimpleNamespace(fixups={0x7000: (0x8000, 0, None, None, None),
                                      0x7008: (0x8000, 0, None, None, None)},
                              symbol_names={0x8000: ['__ZN9IOService10gMetaClassE'],
                                            0x7000: ['__ZN9IOService9metaClassE'],
                                            0x7008: ['__ZN12IOUserClient10superClassE']},
                              in_exec=lambda a: False, section_of=lambda a: '__DATA_CONST,__const')
        matcher = Matcher(orig, nat)
        known = {0x4000: (0x8000, 'metaclass-ctor')}
        self.assertEqual(matcher.pair_data_slots({0x3000}, known), 1)
        self.assertEqual(known[0x3000], (0x7000, 'slot'))

    def test_vtable_ctor_matches_inlined_signed_vptr_and_retain_count(self):
        # bti c; retainCount=1; mix vptr address; pacda x16,x17; str x16,[x0]; ret
        code = struct.pack('<7I', 0xd503245f, 0x52800028, 0xb9000808, 0xf2f9b431,
                           0xdac10a30, 0xf9000010, 0xd65f03c0)
        orig = SimpleNamespace(
            functions={0x1000: {'end': 0x1000 + len(code), 'length': 7, 'calls': [], 'refs': [(0, 0x5000)]}},
            image=SimpleNamespace(read=lambda a, n: code if a == 0x1000 and n == len(code) else b''),
            symbol_names={})
        nat = SimpleNamespace(
            functions={0x2000: {'end': 0x2020, 'length': 8, 'calls': [], 'refs': []}},
            symbol_names={0x6000: ['__ZTV9IOService'], 0x2000: ['__ZN9IOServiceC2EPK11OSMetaClass']},
            named_functions={'__ZN9IOServiceC2EPK11OSMetaClass': 0x2000})
        matcher = Matcher(orig, nat)
        self.assertEqual(matcher.pair_vtable_ctors({0x5000: (0x6000, 'metaclass-vtable')}), 1)
        self.assertEqual(matcher.pairs, {0x1000: 0x2000})
        # A class with both C2Ev and C2(const OSMetaClass*) must not bind ambiguously.
        nat.named_functions['__ZN9IOServiceC2Ev'] = 0x2100
        ambiguous = Matcher(orig, nat)
        self.assertEqual(ambiguous.pair_vtable_ctors({0x5000: (0x6000, 'metaclass-vtable')}), 0)

    def test_unsigned_vptr_store_cannot_supply_a_constructor_identity(self):
        matcher = VtableConstructorAddressTests.make_inputs()
        # A discriminator constant does not prove that the stored vptr was signed.
        code = struct.pack('<6I', 0x52800028, 0xb9000808, 0xf2f9b431,
                           0xd503201f, 0xf9000010, 0xd65f03c0)
        matcher.original.image.read = lambda unused, size: code[:size]
        self.assertEqual(matcher.pair_vtable_ctors({0x5000: (0x8010, 'reference-vtable')}), 0)

    def test_pac_signatures_match_unique_data_and_diversities_without_ambiguity(self):
        from collections import defaultdict
        # movk x17, #0x1234, lsl #48; movk x17, #0x5678, lsl #48; ret
        code = struct.pack('<3I', 0xf2e24691, 0xf2eacf11, 0xd65f03c0)
        orig = SimpleNamespace(
            functions={0x1000: {'end': 0x1000 + len(code), 'refs': [(0, 0x5000)], 'strings': {}}},
            image=SimpleNamespace(read=lambda a, n: code),
            callees=defaultdict(set), symbol_names={})
        nat = SimpleNamespace(
            functions={0x2000: {'end': 0x2000 + len(code), 'refs': [(0, 0x6000)], 'strings': {}}},
            image=SimpleNamespace(read=lambda a, n: code),
            callees=defaultdict(set), symbol_names={})
        matcher = Matcher(orig, nat)
        self.assertEqual(matcher.pair_pac_signatures({0x5000: (0x6000, 'metaclass-ctor')}), 1)
        self.assertEqual(matcher.pairs, {0x1000: 0x2000})

    def test_unique_data_user_ignores_untrusted_data_and_string_conflicts(self):
        orig = SimpleNamespace(functions={0x100: {'refs': [(0, 0x1000)], 'strings': {0: 'alpha'}}}, symbol_names={})
        nat = SimpleNamespace(functions={0x200: {'refs': [(0, 0x2000)], 'strings': {0: 'beta'}}}, symbol_names={})
        matcher = Matcher(orig, nat)
        self.assertEqual(matcher.pair_unique_data_user({0x1000: (0x2000, 'vnodeop-desc')}), 0)
        nat.functions[0x200]['strings'] = {0: 'alpha'}
        self.assertEqual(matcher.pair_unique_data_user({0x1000: (0x2000, 'refs')}), 0)
        self.assertEqual(matcher.pair_unique_data_user({0x1000: (0x2000, 'vnodeop-desc')}), 1)
        self.assertEqual(matcher.pairs, {0x100: 0x200})
