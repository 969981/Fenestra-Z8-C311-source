"""Verify the hash lock and the unpacked SP single-point detection snapshot."""
import hashlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import prepare_sp_af_toolkit as vendor

DATA_FILES = (
    'data/af0447-spans-lite.json',
    'data/af0447-spans.json',
    'data/arena_v35.bin',
    'data/core-hooks.json',
    'data/core-lite-hooks.json',
    'data/core.bin',
    'data/core_lite.bin',
    'data/patches-lite.json',
    'data/patches.json',
)
DOCS_FILES = (
    'docs/01-mechanism.md',
    'docs/02-build.md',
    'docs/03-merge-with-NFP.md',
    'docs/04-test-record.md',
    'docs/05-known-issues.md',
)
COMMIT_PREFIX = 'f1f6ac97'


class SpAfVendorTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(vendor.LOCK.is_file(), 'run scripts/prepare_sp_af_toolkit.py --fetch first')
        self.lock = json.loads(vendor.LOCK.read_text(encoding='utf-8'))

    def test_lock_pins_the_upstream_source(self):
        self.assertEqual(self.lock['schema'], 'fenestra.sp-af-upstream/v1')
        self.assertEqual(self.lock['repository'], 'https://github.com/South-Bridge/z8-single-point-subject-detection')
        self.assertEqual(self.lock['release_tag'], 'v36-lite')
        self.assertTrue(self.lock['source_commit'].startswith(COMMIT_PREFIX), self.lock['source_commit'])

    def test_lock_covers_exactly_the_pinned_file_set(self):
        self.assertEqual(set(self.lock['files']), set(vendor.FILES))
        for name in DATA_FILES + DOCS_FILES + ('LICENSE', 'NOTICE'):
            self.assertIn(name, self.lock['files'])

    def test_lock_values_are_well_formed(self):
        for name, row in self.lock['files'].items():
            self.assertRegex(row['sha256'], r'^[0-9a-f]{64}$', name)
            self.assertIsInstance(row['bytes'], int)
            self.assertGreaterEqual(row['bytes'], 0, name)

    def test_lock_matches_the_unpacked_files(self):
        for name, row in self.lock['files'].items():
            payload = (vendor.OUTPUT / name).read_bytes()
            self.assertEqual(len(payload), row['bytes'], name)
            self.assertEqual(hashlib.sha256(payload).hexdigest(), row['sha256'], name)

    def test_unpacked_directory_carries_upstream_license_and_notice(self):
        self.assertTrue((vendor.OUTPUT / 'LICENSE').is_file())
        self.assertTrue((vendor.OUTPUT / 'NOTICE').is_file())

    def test_source_inventory_registers_the_vendor_directory(self):
        rows = json.loads((ROOT / 'SOURCE-INVENTORY.json').read_text(encoding='utf-8'))['files']
        registered = {row['path'] for row in rows}
        self.assertIn('vendor/SP-z8-spd-v36lite.lock.json', registered)

    def test_prepare_rejects_a_missing_file(self):
        with tempfile.TemporaryDirectory() as temp:
            empty = Path(temp) / 'SP-empty'
            empty.mkdir()
            lock_copy = Path(temp) / 'lock.json'
            lock_copy.write_bytes(vendor.LOCK.read_bytes())
            with self.assertRaises(ValueError):
                vendor.verify(lock_path=lock_copy, output=empty)


if __name__ == '__main__':
    unittest.main()
