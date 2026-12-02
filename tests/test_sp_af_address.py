"""Pin the registered SP single-point detection mask addresses."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / 'docs' / 'plugins' / 'sp_af-addresses.md'

MASK_BASE = 0xA03D49D04
PHOTO_MASK = 0xA03D49D08
VIDEO_MASK = 0xA03D49D0C

MECHANISM_DOC = 'vendor/SP-z8-spd-v36lite/docs/01-mechanism.md'
TEST_RECORD = 'vendor/SP-z8-spd-v36lite/docs/04-test-record.md'


class SpAfAddressRegistration(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DOC.is_file(), f'{DOC.relative_to(ROOT)} is missing')
        self.text = DOC.read_text(encoding='utf-8')

    def address(self, label):
        """Read one address from the table row labeled with `label`."""
        match = re.search(rf'\|\s*{label}[^|\n]*\|\s*`?0x([0-9A-Fa-f]+)`?\s*\|', self.text)
        self.assertIsNotNone(match, f'no address row for {label}')
        return int(match.group(1), 16)

    def test_mask_base(self):
        self.assertEqual(self.address('掩码基址'), MASK_BASE)

    def test_photo_mask(self):
        self.assertEqual(self.address('照片掩码'), PHOTO_MASK)
        self.assertEqual(self.address('照片掩码'), self.address('掩码基址') + 4)

    def test_video_mask(self):
        self.assertEqual(self.address('视频掩码'), VIDEO_MASK)
        self.assertEqual(self.address('视频掩码'), self.address('掩码基址') + 8)

    def test_evidence_cites_sp_mechanism_and_test_record(self):
        self.assertIn(MECHANISM_DOC, self.text)
        self.assertIn(TEST_RECORD, self.text)
        self.assertIn('0x0A02A60668', self.text, 'relocation-table old base missing')
        self.assertIn('DEADBEEF', self.text)
        self.assertIn('冷启动', self.text)

    def test_evidence_cites_rom_record_slot_identity(self):
        self.assertIn('0x44DC3158', self.text)
        self.assertIn('0x44DB7F40', self.text)
        self.assertIn('0x44DB7F70', self.text)
        self.assertIn('0x20', self.text)
        self.assertIn('记录位', self.text)
        self.assertIn('不是块间空隙', self.text)

    def test_known_limitation_notes_reset_and_bank_switch(self):
        self.assertIn('恢复出厂', self.text)
        self.assertIn('库切换', self.text)
        self.assertIn('5.2', self.text)
        self.assertIn('5.3', self.text)

    def test_vendored_docs_carry_the_cited_facts(self):
        mechanism = (ROOT / MECHANISM_DOC).read_text(encoding='utf-8')
        for value in ('0x0A02A60668', '0x0A03D49D04', '0x0A03D49D08', '0x0A03D49D0C'):
            self.assertIn(value, mechanism)
        record = (ROOT / TEST_RECORD).read_text(encoding='utf-8')
        self.assertIn('0xA03D49D08', record)
        self.assertIn('DEADBEEF', record)
        self.assertIn('retained', record)


if __name__ == '__main__':
    unittest.main()
