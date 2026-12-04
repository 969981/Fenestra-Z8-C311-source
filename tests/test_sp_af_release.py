"""The sp_af documents and registrations.

The user doc (docs/plugins/sp_af.md) names the page the module actually
publishes, every toggle row of host/data/sp-af-persist.json, the single
photo/video switch, the four known limitations, the single-writer rule, the
co-install rule and the upstream provenance.  The build doc states the SP
license and the fetch command in the NikonFirmwarePatch form, the addresses
doc pins the copy binding layout, the camera checklist of the test record
names every stock mode row, and both inventories register every sp_af file.
EXCEPTIONS.md stays free of third-party licensors, and the published release
notes do not name sp_af.  No device is used.
"""
import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]

DOC = ROOT / 'docs/plugins/sp_af.md'
ADDRESSES = ROOT / 'docs/plugins/sp_af-addresses.md'
TEST_RECORD = ROOT / 'docs/plugins/sp_af-test-record.md'
BUILD_DOC = ROOT / 'docs/z8-build.zh-CN.md'
# The published release notes are records of what shipped; sp_af is not in them.
PUBLISHED_NOTES = ('docs/releases/wlm-current-20261126.md', 'docs/releases/wlm-current-20261128.md',
                   'docs/releases/wlm-current-20261128-manifest.json',
                   'docs/releases/wlm-current-20261128-verification.json')
MODULE = ROOT / 'modules/sp_af/module.c'
PERSIST = ROOT / 'host/data/sp-af-persist.json'
LOCK = ROOT / 'vendor/SP-z8-spd-v36lite.lock.json'
PREPARE = 'scripts/prepare_sp_af_toolkit.py'
SOURCE_INVENTORY = ROOT / 'SOURCE-INVENTORY.json'
PORT_INVENTORY = ROOT / 'Z8-PORT-INVENTORY.json'
EXCEPTIONS = ROOT / 'EXCEPTIONS.md'
# Every file the sp_af plugin adds to the source tree.
NEW_FILES = ('docs/plugins/sp_af.md', 'docs/plugins/sp_af-addresses.md', 'docs/plugins/sp_af-test-record.md',
             'docs/z8-build.zh-CN.md', 'host/build_z8_sp_af.py', 'host/z8_native_capsule.py',
             'host/data/sp-af-arena.json', 'host/data/sp-af-extracted.json', 'host/data/sp-af-patches.json',
             'host/data/sp-af-persist.json', 'host/data/sp-af-slotmap.json', 'modules/sp_af/module.c',
             'nativepacks/sp_af/component_entry.S', 'nativepacks/sp_af/sp_af.ld', 'nativepacks/sp_af/write_handler.S',
             'scripts/audit_card.py', 'scripts/inject_exfat.py', 'scripts/sp_af_session.py',
             'tests/test_sp_af_address.py', 'tests/test_sp_af_arena.py', 'tests/test_sp_af_build.py',
             'tests/test_sp_af_extraction.py', 'tests/test_sp_af_module.c', 'tests/test_sp_af_module.py',
             'tests/test_sp_af_module_core.c', 'tests/test_sp_af_patches.py', 'tests/test_sp_af_persist.py',
             'tests/test_sp_af_release.py', 'tests/test_sp_af_vendor.py', 'tests/wlm_fixtures.py')
# The vendor registration follows the NikonFirmwarePatch precedent: the lock and
# the prepare script are source; the unpacked snapshot stays local.
VENDOR_FILES = ('vendor/SP-z8-spd-v36lite.lock.json', PREPARE)
UPSTREAM = 'https://github.com/South-Bridge/z8-single-point-subject-detection'
UPSTREAM_TAG = 'v36-lite'
UPSTREAM_COMMIT = 'f1f6ac97fc7eff3b04bfbce72c23597a351f88f0'
LICENSE_SENTENCE = 'SP 快照按该项目的 GPL-3.0 许可使用'
# The pinned build commands (host/build_sdk_module.py then host/build_z8_sp_af.py --frontend).
FRONTEND_COMMAND = 'python host/build_sdk_module.py modules/sp_af/module.c --id sp_af --required 0x3f0000 --target z8-c311'
BUILDER_COMMAND = 'python host/build_z8_sp_af.py --foundation'
FINAL_SHA256 = '99b33dfd2489320bde8673df445c6575c9a68ebc1722ca9fab6085b92cdda5e6'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_text(path):
    return path.read_text(encoding='utf-8')


def page_label():
    """The label the module puts on its page, which is the Z8Mouldes entry."""
    match = re.search(r'if\(stage==PAGE\)\s*\{[^\n]*text\(c\.label,"([^"]+)"\)', read_text(MODULE))
    if not match:
        raise AssertionError('modules/sp_af/module.c no longer labels its page in the PAGE branch')
    return match.group(1)


def sections(text):
    """{'## heading': body} for one Markdown document."""
    return {match.group(1): match.group(2) for match in re.finditer(r'^## (.+?)\n(.*?)(?=^## |\Z)', text, re.M | re.S)}


class SpAfPluginDoc(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DOC.is_file(), f'{DOC.relative_to(ROOT)} is missing')
        self.text = read_text(DOC)
        self.sections = sections(self.text)

    def test_the_header_names_the_file_and_the_page_the_module_publishes(self):
        # card_wav.md's header form: file, entry path, foundation, install link
        label = page_label()
        self.assertRegex(self.text, r'^# [^\n]+\n\n\*\*文件\*\* `sp_af\.wlm`，\*\*入口\*\* 设定菜单 → Z8Mouldes → '
                         + re.escape(label) + r'。\n')
        self.assertIn('Z8Mouldes → ' + label, self.text)
        self.assertIn('cold-retry3', self.text)
        self.assertIn('../z8-usage.zh-CN.md#安装插件', self.text)
        # sp_af is not in a published bundle: the header points at the local build and names the file's SHA-256
        self.assertIn('../z8-build.zh-CN.md#sp-单点-af-拍摄对象侦测', self.text)
        self.assertIn(FINAL_SHA256, self.text)

    def test_every_toggle_row_of_the_persist_data_is_explained(self):
        self.assertIn('逐模式开关', self.sections)
        body = self.sections['逐模式开关']
        rows = json.loads(read_text(PERSIST))['rows']
        for row in rows:
            self.assertIn(row['label'], body, row['label'])
        self.assertEqual(len(rows), 11)
        for value in ('0x5F0', '0x6F0', '默认值'):
            self.assertIn(value, body, value)
        self.assertEqual(len(re.findall(r'^\d+\. ', body, re.M)), 0, 'the rows read as a list or a table, not steps')

    def test_photo_and_video_share_one_switch(self):
        body = self.sections['逐模式开关']
        self.assertIn('照片和视频', body)
        self.assertIn('同一个开关', body)
        # rows that exist in one domain only write that domain
        self.assertIn('只写照片', body)
        self.assertIn('只写视频', body)
        self.assertIn('单点AF', body)

    def test_the_four_known_limitations_are_stated(self):
        self.assertIn('已知限制', self.sections)
        body = self.sections['已知限制']
        # four bullets, each opening with the limitation it names (topic sentence first)
        leads = [match.group(1) for match in re.finditer(r'^- ([^。]+)。', body, re.M)]
        self.assertEqual(len(leads), 4, 'four limitation bullets')
        heads = [lead[:10] for lead in leads]
        for note in ('不自动刷新', '取电池', '库切换', '恢复出厂'):
            self.assertEqual(sum(note in head for head in heads), 1, f'exactly one limitation bullet opens with {note}')
        # a reset or a bank switch rewrites the record slot together with the
        # marker, so the next boot seeds the defaults again instead of all-off
        self.assertIn('回到默认值', body)
        self.assertIn('不是全部关闭', body)
        self.assertIn('正常关机', body, 'the battery-pull note names the clean path that keeps the changes')

    def test_the_page_is_the_only_writer_of_the_mask_words(self):
        body = self.sections['已知限制']
        self.assertIn('唯一的写入方', body)
        self.assertIn('原厂菜单', body)

    def test_the_co_install_rule_matches_card_wav(self):
        # The locale carrier upstream is any of the five feature WLMs, which embed shared.locale.
        self.assertIn('card_wav', self.text)
        self.assertIn('五个功能 WLM', self.text)
        self.assertIn('shared.locale', self.text)
        self.assertIn('装载失败', self.text)

    def test_the_verification_status_is_stated_honestly(self):
        self.assertIn('验证状态', self.sections)
        body = self.sections['验证状态']
        self.assertIn('z8-qemu', body)
        self.assertIn('真机', body)
        self.assertIn('上游', body)
        # the camera verification is done and the card carried the published set, not a local bundle
        self.assertIn('真机核验已完成', body)
        self.assertIn('已发布整合包', body)
        self.assertIn('未做专项核验', body)

    def test_the_provenance_section_names_the_upstream_release_and_license(self):
        self.assertIn('功能来源与移植', self.sections)
        body = self.sections['功能来源与移植']
        self.assertIn(UPSTREAM, body)
        self.assertIn(UPSTREAM_TAG, body)
        self.assertIn(UPSTREAM_COMMIT[:8], body)
        self.assertIn('GPL-3.0', body)
        self.assertIn('sp_af-addresses.md', body)
        # the cited facts are the locked ones
        lock = json.loads(read_text(LOCK))
        self.assertEqual((lock['repository'], lock['release_tag'], lock['source_commit']), (UPSTREAM, UPSTREAM_TAG, UPSTREAM_COMMIT))
        self.assertEqual(lock['license'], 'GPL-3.0-only')


class SpAfRegistrations(unittest.TestCase):
    def test_the_published_release_notes_do_not_name_sp_af(self):
        for name in PUBLISHED_NOTES:
            self.assertNotIn('sp_af', read_text(ROOT / name), name)

    def test_the_build_doc_states_the_sp_license_in_the_nikonfirmwarepatch_form(self):
        text = read_text(BUILD_DOC)
        self.assertIn(LICENSE_SENTENCE, text)
        self.assertIn(UPSTREAM + '/tree/' + UPSTREAM_TAG, text)
        # what is needed, then what the script does, then the license sentence, then the command
        self.assertRegex(text, LICENSE_SENTENCE + r'。\n\n```sh\npython scripts/prepare_sp_af_toolkit\.py --fetch\n```')
        self.assertIn('f1f6ac97', text)

    def test_exceptions_md_names_no_third_party_licensor(self):
        text = read_text(EXCEPTIONS)
        for word in ('South-Bridge', 'GPL', 'NikonFirmwarePatch', 'z8-single-point', 'sp_af', 'card-wav'):
            self.assertNotIn(word, text, word)

    def test_the_prepare_script_locks_the_cited_upstream(self):
        source = read_text(ROOT / PREPARE)
        self.assertIn(f"REPOSITORY = '{UPSTREAM}'", source)
        self.assertIn(f"TAG = '{UPSTREAM_TAG}'", source)
        self.assertIn(f"EXPECTED_COMMIT = '{UPSTREAM_COMMIT}'", source)

    def test_the_build_doc_carries_the_frontend_and_builder_commands(self):
        text = read_text(BUILD_DOC)
        self.assertEqual(text.count('## SP 单点 AF 拍摄对象侦测'), 1)
        section = sections(text)['SP 单点 AF 拍摄对象侦测']
        commands = [line for line in section.splitlines()
                    if line.startswith(('python host/build_sdk_module.py', 'python host/build_z8_sp_af.py'))]
        self.assertEqual(commands[0].split(' --llvm-bin')[0], FRONTEND_COMMAND)
        self.assertTrue(commands[0].endswith('--llvm-bin $llvm --output-dir build/local-sp-af-frontend'), commands[0])
        self.assertTrue(commands[1].startswith(BUILDER_COMMAND), commands[1])
        self.assertIn('--frontend build/local-sp-af-frontend/sp_af.wlm', commands[1], 'the builder takes the frontend the first command wrote')
        self.assertTrue(commands[1].endswith('--llvm-bin $llvm --out build/local-sp-af'), commands[1])
        self.assertIn(FINAL_SHA256, section)
        self.assertIn('plugins/sp_af.md', section)

    def test_the_addresses_doc_pins_the_copy_binding_layout(self):
        # Task 7 review: the read binding's arg[0] must be FX_BIND_COPY; a CALL
        # op on a TABLE binding returns FX_CAPABILITY and the module exits.  The
        # layout sentence must agree with the data file the module is tested against.
        text = read_text(ADDRESSES)
        call = json.loads(read_text(PERSIST))['paths']['read']['call']
        self.assertEqual((call['op'], call['offset'], call['count']), ('FX_BIND_COPY', 0, 8))
        self.assertRegex(text, rf'arg\[0\] 是 {call["op"]}（值 4）')
        self.assertNotRegex(text, r'arg\[0\] 是 FX_BIND_CALL')
        self.assertRegex(text, r'arg\[0\] 写成 FX_BIND_CALL[^。\n]*FX_CAPABILITY')

    def test_the_camera_checklist_names_every_stock_mode_row(self):
        # Ruling U-4: checklist item 6 (原厂行为回归) of the test record must name every
        # AF-area row of the mode table except 单点AF, which item 5 covers, using the exact
        # row labels the camera shows, and must state the default-on and default-off expectations.
        text = read_text(TEST_RECORD)
        item = re.search(r'(?m)^6\. 原厂行为回归：(.+)$', text)
        self.assertIsNotNone(item, 'checklist item 6 (原厂行为回归) is missing from the test record')
        body = item.group(1)
        rows = json.loads(read_text(PERSIST))['rows']
        self.assertEqual(len(rows), 11)
        for row in rows:
            if row['label'] != '单点AF':
                self.assertIn(row['label'], body, f'checklist item 6 does not name {row["label"]}')
        self.assertNotIn('单点AF', body, 'item 6 is the stock-behaviour regression; 单点AF is item 5')
        self.assertIn('默认开启', body)
        self.assertIn('默认关闭', body)
        self.assertIn('sp_af.md', body)
        # the result table still carries the item
        self.assertRegex(text, r'(?m)^\| 6 原厂行为回归')

    def test_source_inventory_lists_the_release_files(self):
        rows = {row['path']: row for row in json.loads(read_text(SOURCE_INVENTORY))['files']}
        for name in (*NEW_FILES, *VENDOR_FILES):
            self.assertTrue(name in rows, f'{name} is not in SOURCE-INVENTORY.json')
            data = (ROOT / name).read_bytes()
            self.assertEqual((rows[name]['bytes'], rows[name]['sha256']), (len(data), sha(data)), name)
        # the unpacked snapshot never becomes source; its lock is the registration
        self.assertEqual([name for name in rows if name.startswith('vendor/SP-z8-spd-v36lite/')], [])

    def test_port_inventory_lists_the_release_files(self):
        rows = json.loads(read_text(PORT_INVENTORY))['files']
        for name in (*NEW_FILES, *VENDOR_FILES):
            self.assertTrue(name in rows, f'{name} is not in Z8-PORT-INVENTORY.json')
            self.assertEqual(rows[name], sha((ROOT / name).read_bytes()), name)


if __name__ == '__main__':
    unittest.main()
