"""Pin the SP single-point detection stock-side patch set and its mask consumer map."""
import hashlib
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))

from z8_wlm_v051_validation import FOUNDATION_SHA
from z8_native_capsule import branch_target, branch_word
from z8_native_profile import BASE, STOCK_SHA256

DATA = ROOT / 'host' / 'data' / 'sp-af-patches.json'
DOC = ROOT / 'docs' / 'plugins' / 'sp_af-addresses.md'
VENDOR = ROOT / 'vendor' / 'SP-z8-spd-v36lite' / 'data' / 'patches-lite.json'
FOUNDATION = ROOT / 'inputs' / 'cold-retry3-main.bin'

SCHEMA = 'fenestra.sp-af-patches/v1'
SLOT = 0x409B0000
SP_ARENA = 0x401E4000
RETARGETED = {
    # name: (linked, slot offset, SP new_hex, SP arena offset)
    'entry_S1_producer': (True, 0x0, '5e92cf97', 0x0),
    'entry_S2_dualbox_E': (False, 0x1D50, 'a382f917', 0x1D50),
}
DROPPED = ('toggle_hook', 'mask_literal_A', 'mask_literal_B', 'public_version', 'identity_runtime',
           'identity_trailer', 'carrier_photo_storage', 'carrier_photo_aux',
           'carrier_video_storage', 'carrier_video_aux')
MASKS = ('mask_4042C044', 'mask_40DB64B4', 'mask_40DFC6B8', 'mask_40E2CC14', 'mask_40E3E698',
         'mask_40F18DE8', 'mask_40F2D450', 'mask_40F2D7CC', 'mask_40F2CC68', 'mask_40F2ED7C',
         'mask_40FDBC7C')
OTHERS = ('naturalize_40e2f7e4', 'cond_branch_40f2cb70', 'logical_imm_4102fee4')
CONCLUSIONS = (
    ('结论一', ('0x40F411E4', '0x40F41208', '0x0A03D49D04', '0x40F411E8', '0x40F411EC')),
    ('结论二', ('0x40F413AC', '0x40F41464', '0x40F41394', '0x40F4143C', '0x1AB', '0x1B1')),
    ('结论三', ('0xA03D49D04', '0x44DB7F40', '0x44DB7F70', '0x44DC3168', '0x40F414D0', '只有一个写入方')),
    ('结论四', ('0x40F3AA74', '0x0A02A60668', '0x44ECB668', '0x40F3AA8C', '0x40F3911C', '0x40F433EC')),
)


def word(hex_text):
    """Little-endian 32-bit word of a 4-byte hex string."""
    return int.from_bytes(bytes.fromhex(hex_text), 'little')


def movz_imm(text):
    """Decode MOVZ Wd,#imm16 (hw=0); return (Rd, imm16) or None."""
    value = word(text)
    if value & 0xFF800000 != 0x52800000 or (value >> 21) & 3:
        return None
    return value & 0x1F, (value >> 5) & 0xFFFF


def bcond_target(source, text):
    """Target of a B.cond word at `source`, or None."""
    value = word(text)
    if value & 0xFF000010 != 0x54000000:
        return None
    immediate = (value >> 5) & 0x7FFFF
    if immediate & 0x40000:
        immediate -= 0x80000
    return source + immediate * 4


def orr_wzr_imm(text):
    """Decode ORR Wd,WZR,# bitmask (N=0, 32-bit); return the immediate or None."""
    value = word(text)
    if value & 0xFF800000 != 0x32000000 or (value >> 5) & 0x1F != 31:
        return None
    immr, imms = (value >> 16) & 0x3F, (value >> 10) & 0x3F
    length = 5
    while length >= 0 and (imms >> length) & 1:
        length -= 1
    esize = 1 << length if length >= 0 else 0
    levels = esize - 1
    ones = (imms & levels) + 1
    if not esize or ones >= esize:
        return None  # an all-ones element is not a valid logical immediate
    welem = (1 << ones) - 1
    rotate = immr & levels
    welem = ((welem >> rotate) | (welem << (esize - rotate))) & ((1 << esize) - 1)
    result = 0
    for _ in range(32 // esize):
        result = result << esize | welem
    return result


class SpAfPatches(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DATA.is_file(), f'{DATA.relative_to(ROOT)} is missing')
        self.data = json.loads(DATA.read_text(encoding='utf-8'))
        self.patches = self.data['patches']
        self.by_name = {row['name']: row for row in self.patches}

    def vendor(self):
        if not VENDOR.is_file():
            self.skipTest('vendor snapshot missing; run scripts/prepare_sp_af_toolkit.py --fetch')
        return {row['name']: row for row in json.loads(VENDOR.read_text(encoding='utf-8'))['patches']}

    def doc(self):
        self.assertTrue(DOC.is_file(), f'{DOC.relative_to(ROOT)} is missing')
        return DOC.read_text(encoding='utf-8')

    def test_schema_and_sixteen_unique_entries(self):
        self.assertEqual(self.data['schema'], SCHEMA)
        self.assertEqual(len(self.patches), 16)
        self.assertEqual(len(self.by_name), 16)
        self.assertEqual(int(self.data['slot'], 16), SLOT)
        self.assertEqual(self.data['target']['stock_main_sha256'], STOCK_SHA256)
        self.assertEqual(self.data['target']['foundation_main_sha256'], FOUNDATION_SHA)
        self.assertEqual(self.data['target']['base'], '0x%x' % BASE)

    def test_entries_match_the_vendor_patches_except_the_two_entry_targets(self):
        vendor = self.vendor()
        self.assertEqual(set(self.by_name), set(MASKS) | set(RETARGETED) | set(OTHERS))
        self.assertFalse(set(self.by_name) & set(DROPPED), 'a dropped patch leaked into the set')
        for name, row in self.by_name.items():
            source = vendor[name]
            self.assertEqual(row['va'], source['va'], name)
            self.assertEqual(row['file_offset'], source['file_offset'], name)
            self.assertEqual(row['width'], source['width'], name)
            self.assertEqual(row['old_hex'], source['old_hex'], name)
            if name in RETARGETED:
                self.assertNotEqual(row['new_hex'], source['new_hex'], name)
            else:
                self.assertEqual(row['new_hex'], source['new_hex'], name)
        self.assertEqual(self.data['source']['patches_sha256'],
                         hashlib.sha256(VENDOR.read_bytes()).hexdigest())

    def test_old_and_new_have_equal_aligned_widths(self):
        for row in self.patches:
            name = row['name']
            old, new = bytes.fromhex(row['old_hex']), bytes.fromhex(row['new_hex'])
            self.assertEqual(len(old), len(new), name)
            self.assertEqual(len(new), row['width'], name)
            self.assertEqual(row['width'] % 4, 0, name)
            va = int(row['va'], 16)
            self.assertEqual(va % 4, 0, name)
            self.assertEqual(va, int(row['file_offset'], 16) + BASE, name)
            self.assertEqual(row['kind'], 'INSTRUCTION', name)
            self.assertRegex(row['old_hex'], r'^[0-9a-f]+$')
            self.assertRegex(row['new_hex'], r'^[0-9a-f]+$')

    def test_entry_branches_decode_into_the_slot(self):
        for name, (linked, offset, sp_hex, sp_offset) in RETARGETED.items():
            row = self.by_name[name]
            source = int(row['va'], 16)
            # The SP word and our word share the opcode class (B or BL); only imm26 differs.
            sp, ours = word(sp_hex), word(row['new_hex'])
            self.assertEqual(sp & 0xFC000000, ours & 0xFC000000, name)
            self.assertEqual(ours >> 26, 0x25 if linked else 0x05, name)
            self.assertEqual(branch_target(source, sp), SP_ARENA + sp_offset, name)
            self.assertEqual(branch_target(source, ours), SLOT + offset, name)
            # Re-encode from the slot target with the repository encoder and compare bytes.
            self.assertEqual(branch_word(source, SLOT + offset, linked=linked).hex(), row['new_hex'], name)
            # The producer preimage is the stock BL; the dual-box preimage is CMP (not a branch).
            self.assertEqual(branch_target(source, word(row['old_hex'])), 0x40E236B0 if linked else None, name)

    def test_every_old_value_matches_the_foundation_image(self):
        if not FOUNDATION.is_file():
            self.skipTest('foundation image missing (local input inputs/cold-retry3-main.bin)')
        image = FOUNDATION.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), FOUNDATION_SHA)
        for row in self.patches:
            offset, width = int(row['file_offset'], 16), row['width']
            self.assertEqual(image[offset:offset + width].hex(), row['old_hex'], row['name'])

    def test_mask_immediates_widen_and_add_the_single_point_bit(self):
        for name in MASKS:
            row = self.by_name[name]
            old, new = movz_imm(row['old_hex']), movz_imm(row['new_hex'])
            self.assertIsNotNone(old, name)
            self.assertIsNotNone(new, name)
            self.assertEqual(old[0], new[0], name)
            self.assertEqual(new[1] & old[1], old[1], name)
            self.assertEqual(new[1] & ~old[1] & 0x2, 0x2, name)
            self.assertNotEqual(new[1], old[1], name)

    def test_conditional_branch_keeps_its_target_and_loses_its_condition(self):
        row = self.by_name['cond_branch_40f2cb70']
        source = int(row['va'], 16)
        self.assertIsNotNone(bcond_target(source, row['old_hex']))
        self.assertEqual(bcond_target(source, row['old_hex']),
                         branch_target(source, word(row['new_hex'])))
        self.assertEqual(row['new_hex'], '18000014')

    def test_logical_immediate_widens_the_mask(self):
        row = self.by_name['logical_imm_4102fee4']
        self.assertEqual(orr_wzr_imm(row['old_hex']), 0x3FF8)
        self.assertEqual(orr_wzr_imm(row['new_hex']), 0x3FFE)
        # mov w8,#1 (the naturalization preimage) is the same ORR form with immediate 1.
        self.assertEqual(orr_wzr_imm(self.by_name['naturalize_40e2f7e4']['old_hex']), 0x1)

    def test_seed_naturalization_branches_to_the_stock_helper(self):
        row = self.by_name['naturalize_40e2f7e4']
        source = int(row['va'], 16)
        self.assertEqual(branch_target(source, word(row['new_hex'])), 0x40E2F7D0)
        self.assertEqual(row['old_hex'], 'e8030032')

    def test_unreachable_mask_is_annotated(self):
        row = self.by_name['mask_40F18DE8']
        self.assertIn('不可达', row['purpose'] + row.get('note', ''))
        self.assertTrue(row.get('unreachable_path'), 'mask_40F18DE8 must carry the unreachable-path flag')

    def test_every_entry_points_at_a_document_section(self):
        headings = {line.lstrip('#').strip() for line in self.doc().splitlines() if line.startswith('#')}
        for row in self.patches:
            self.assertTrue(row['purpose'].strip(), row['name'])
            evidence = row['evidence']
            self.assertEqual(evidence['doc'], 'docs/plugins/sp_af-addresses.md', row['name'])
            self.assertIn(evidence['section'], headings, f'{row["name"]}: section heading missing')

    def test_document_carries_the_four_consumer_map_conclusions(self):
        text = self.doc()
        for label, tokens in CONCLUSIONS:
            match = re.search(rf'^###\s+{label}[^\n]*$', text, re.M)
            self.assertIsNotNone(match, f'{label} heading missing')
            start = match.end()
            following = re.search(r'^###?\s', text[start:], re.M)
            body = text[start:start + following.start()] if following else text[start:]
            for token in tokens:
                self.assertIn(token, body, f'{label} lacks {token}')

    def test_capstone_decodes_the_sixteen_new_words_as_expected(self):
        if importlib.util.find_spec('capstone') is None:
            self.skipTest('capstone is not installed')
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        expected = {
            'entry_S1_producer': ('bl', '#0x409b0000'), 'entry_S2_dualbox_E': ('b', '#0x409b1d50'),
            'cond_branch_40f2cb70': ('b', '#0x40f2cbd0'), 'naturalize_40e2f7e4': ('b', '#0x40e2f7d0'),
            # capstone prints ORR with WZR as MOV; llvm-objdump prints the explicit ORR form.
            'logical_imm_4102fee4': ('mov', 'w9, #0x3ffe'),
        }
        for row in self.patches:
            source = int(row['va'], 16)
            decoded = list(md.disasm(bytes.fromhex(row['new_hex']), source))
            self.assertEqual(len(decoded), 1, row['name'])
            new = decoded[0]
            # The human-readable old/new fields carry capstone's rendering of the bytes.
            (old,), = [list(md.disasm(bytes.fromhex(row['old_hex']), source))]
            self.assertEqual(row['old'], f'{old.mnemonic} {old.op_str}', row['name'])
            self.assertEqual(row['new'], f'{new.mnemonic} {new.op_str}', row['name'])
            if row['name'] in expected:
                mnemonic, operand = expected[row['name']]
                self.assertEqual((new.mnemonic, new.op_str), (mnemonic, operand), row['name'])
            else:
                self.assertIn(row['name'], MASKS, row['name'])
                self.assertEqual(new.mnemonic, 'mov', row['name'])
                self.assertEqual(new.op_str.split(',')[0].strip(), 'w%d' % movz_imm(row['new_hex'])[0],
                                 row['name'])
                self.assertEqual(int(new.op_str.split('#')[1], 16), movz_imm(row['new_hex'])[1], row['name'])


if __name__ == '__main__':
    unittest.main()
