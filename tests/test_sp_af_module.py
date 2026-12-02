"""Build the sp_af frontend with the pinned command and drive its page logic through two host transports.

tests/test_sp_af_module.c includes the real module and runs it against an
explicit copied-message transport that mirrors the core's declare, open,
copy, call-frame, put and input paths and the slot's write handler; it adds a
deferred write, which the real core cannot be made to produce on demand.
tests/test_sp_af_module_core.c runs the same module through the real
src/services.c and src/platform.c dispatch. The first fixture also prints the
module's constant tables (--dump), which are compared here with
host/data/sp-af-persist.json. The final bundle is produced by re-running the
Task 6 builder with --frontend (Ruling R1).
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
sys.path.insert(1, str(ROOT / 'tests'))

from module_header import validate_package
from toolchain import host_compiler
from wlm_bundle import decode_bundle
from z8_chinese_text import audit_sources
from z8_native_profile import STOCK_SHA256

try:
    import build_z8_sp_af
except ModuleNotFoundError as error:  # RED until Task 6's builder exists
    if error.name != 'build_z8_sp_af':
        raise
    build_z8_sp_af = None

MODULE = ROOT / 'modules/sp_af/module.c'
PERSIST = ROOT / 'host/data/sp-af-persist.json'
DRIVER = ROOT / 'tests/test_sp_af_module.c'
CORE_DRIVER = ROOT / 'tests/test_sp_af_module_core.c'
FOUNDATION = ROOT / 'inputs/cold-retry3-main.bin'
VENDOR = ROOT / 'vendor/SP-z8-spd-v36lite'
TOOLS = ROOT.parent.parent / 'tools'
LLVM = TOOLS / 'LLVM-19.1.5-Linux-X64/bin'
TARGET = bytes.fromhex(STOCK_SHA256)
REQUIRED = 0x3F0000          # QUERY|MEMORY|FILES|NATIVE|MENU|BINDING
# src/services.c execute(): the capability each service the module uses demands
SERVICE_GATES = {1 << 16: 'FX_S_LIFECYCLE (QUERY)', 1 << 20: 'FX_S_UI PUT (MENU)',
                 (1 << 16) | (1 << 20): 'FX_S_UI POLL (QUERY|MENU)', 1 << 21: 'FX_S_PLATFORM (BINDING)'}
# src/platform.c declare_binding: a declaration needs NATIVE in the owner's capabilities
CORE_SOURCES = ['src/services.c', 'src/platform.c', 'src/binding_store.c', 'src/memory.c', 'src/native_call.c']
BUILT = {}
FLAGS = ['-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-Wconversion', '-Wshadow']


def hexint(value):
    return int(value, 16) if isinstance(value, str) else value


def run(command, timeout=180):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=timeout, encoding='utf-8')


def stock_binding_names():
    """Every binding name the Z8 core installs before a module runs."""
    import build_sdk_module
    profile = build_sdk_module.sdk_profiles()['z8-c311']
    names = set(profile['functions']) | set(profile['tables'])
    names |= set(re.findall(r'"([a-z0-9][a-z0-9.-]*)"\s*,\s*FX_BIND_', (ROOT / 'host/platform_profiles.py').read_text(encoding='utf-8')))
    # names of the native pack providers the loader may add (src/pack_registry.c fx_native_pack_platform)
    for source in ('host/z8_wlm_native_recipes.py', 'host/build_wlm_native_components.py'):
        names |= set(re.findall(r'"((?:camera|rtos|core|mmu|capsule|nativepack|pack)\.[a-z0-9._-]+)"', (ROOT / source).read_text(encoding='utf-8')))
    for source in (ROOT / 'nativepacks').rglob('*.[cS]'):
        names |= set(re.findall(r'"((?:camera|rtos|core|mmu|capsule|nativepack|pack)\.[a-z0-9._-]+)"', source.read_text(encoding='utf-8')))
    return names


class SpAfModule(unittest.TestCase):
    @classmethod
    def build_module(cls):
        if 'module' not in BUILT:
            holder = Path(tempfile.mkdtemp(prefix='sp-af-module-', dir=ROOT / 'build'))
            try:
                BUILT['module'] = run([sys.executable, '-B', ROOT / 'host/build_sdk_module.py', MODULE, '--id', 'sp_af',
                                       '--required', hex(REQUIRED), '--target', 'z8-c311', '--output-dir', holder / 'frontend',
                                       '--llvm-bin', LLVM])
                BUILT['out'] = holder / 'frontend'
            except BaseException:
                shutil.rmtree(holder, ignore_errors=True)
                raise
            cls.addClassCleanup(shutil.rmtree, holder, ignore_errors=True)
        return BUILT['module']

    @classmethod
    def compile_driver(cls, source, name, sources):
        if name not in BUILT:
            cc = host_compiler()
            exe = BUILT['out'].parent / (name + ('.exe' if os.name == 'nt' else ''))
            flags = FLAGS + ['-I' + str(ROOT / 'include')]
            flags += ['-fuse-ld=lld', '-Wl,/OPT:REF'] if os.name == 'nt' else ['-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections']
            result = run([cc, *flags, source, *[ROOT / s for s in sources], '-o', exe], timeout=120)
            BUILT[name] = (result, exe)
        return BUILT[name]

    @classmethod
    def mirror_driver(cls):
        return cls.compile_driver(DRIVER, 'sp_af_driver', ['src/memory.c'])

    @classmethod
    def core_driver(cls):
        return cls.compile_driver(CORE_DRIVER, 'sp_af_core_driver', CORE_SOURCES)

    def setUp(self):
        self.assertTrue(MODULE.is_file(), 'modules/sp_af/module.c is missing')
        self.assertTrue(DRIVER.is_file(), 'tests/test_sp_af_module.c is missing')
        self.assertTrue(CORE_DRIVER.is_file(), 'tests/test_sp_af_module_core.c is missing')
        for path in (LLVM, FOUNDATION, VENDOR):
            if not path.exists():
                self.skipTest(f'{path} missing (local inputs)')
        for source in CORE_SOURCES:
            self.assertTrue((ROOT / source).is_file(), f'{source} missing: the real core dispatch is the reference')
        (ROOT / 'build').mkdir(exist_ok=True)

    def test_module_builds_with_the_pinned_command(self):
        result = self.build_module()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = BUILT['out']
        wlm = (out / 'sp_af.wlm').read_bytes()
        self.assertTrue((out / 'module.json').is_file())
        report = json.loads((out / 'module.json').read_text(encoding='utf-8'))
        self.assertEqual(report['modules'], [dict(id='sp_af', file='sp_af.wlm', sha256=hashlib.sha256(wlm).hexdigest(),
                                                 bytes=len(wlm), required=REQUIRED, optional=0, enabled=True)])
        self.assertEqual(report['target'], 'z8-c311')
        self.assertEqual(report['module_target_sha256'], STOCK_SHA256)
        self.assertEqual((report['optimize'], report['simd']), ('2', False))
        self.assertIn('modules/sp_af/module.c', report['sources'])
        self.assertEqual(report['sources']['modules/sp_af/module.c'], hashlib.sha256(MODULE.read_bytes()).hexdigest())
        # every service the module uses passes the src/services.c capability gate, and declare_binding sees NATIVE
        for gate in (*SERVICE_GATES, 1 << 19):
            self.assertEqual(REQUIRED & gate, gate, hex(gate))
        preflight = validate_package(wlm, TARGET)
        self.assertEqual(preflight['entry_abi'], 1)
        # the words travel as plain integers in the call frame: the module needs no FP/SIMD capability
        self.assertEqual(REQUIRED & (1 << 22), 0)
        # a second build of the same source is byte-identical
        holder = Path(tempfile.mkdtemp(prefix='sp-af-module-again-', dir=ROOT / 'build'))
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        again = run([sys.executable, '-B', ROOT / 'host/build_sdk_module.py', MODULE, '--id', 'sp_af', '--required', hex(REQUIRED),
                     '--target', 'z8-c311', '--output-dir', holder / 'frontend', '--llvm-bin', LLVM])
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual((holder / 'frontend/sp_af.wlm').read_bytes(), wlm)

    def test_module_tables_match_the_persist_data(self):
        self.assertTrue(PERSIST.is_file(), f'{PERSIST.relative_to(ROOT)} is missing')
        result, exe = self.mirror_driver()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(PERSIST.read_text(encoding='utf-8'))
        result = run([exe, '--dump'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = [dict(re.findall(r'(\w+)=(\S+)', line)) for line in result.stdout.splitlines() if line.startswith('row ')]
        bindings = [dict(re.findall(r'(\w+)=(\S+)', line)) for line in result.stdout.splitlines() if line.startswith('binding ')]
        limits = dict(re.findall(r'(\w+)=(\S+)', next(l for l in result.stdout.splitlines() if l.startswith('limits '))))
        # the row table: every bit once, in bit order, with the gate modes, the stock text id and the stock name
        self.assertEqual([hexint(r['bit']) for r in rows], [hexint(r['bit']) for r in data['rows']])
        for index, (dump, row) in enumerate(zip(rows, data['rows'])):
            photo, video = row['photo'] or {'mode': 0}, row['video'] or {'mode': 0}
            self.assertEqual(int(dump['index']), index)
            self.assertEqual((int(dump['photo_mode']), int(dump['video_mode'])), (photo['mode'], video['mode']))
            self.assertEqual(int(dump['sub_mode']), row['photo'].get('sub_mode', 0) if row['photo'] else 0)
            self.assertEqual(hexint(dump['text']), hexint((row['photo'] or row['video'])['text']))
            self.assertEqual(dump['label'], row['label'])
        self.assertEqual((hexint(limits['photo_bits']), hexint(limits['video_bits']), int(limits['rows'])),
                         (hexint(data['photo_bits']), hexint(data['video_bits']), len(data['rows'])))
        self.assertEqual((int(limits['page']), int(limits['row_id']), int(limits['status'])), (1, 2, 2 + len(data['rows'])))
        self.assertLessEqual(int(limits['status']), 16, 'page, rows and status stay inside the 16 inline controls')
        # the two bindings are exactly the arena calling convention
        self.assertEqual([b['name'] for b in bindings], ['sp_af.mask', 'sp_af.write'])
        mask, write = bindings
        paths = data['paths']
        self.assertEqual((int(mask['kind']), int(mask['abi']), int(mask['bytes']), int(mask['flags']), hexint(mask['address'])),
                         (2, 2, 8, 1, hexint(paths['read']['address'])))           # FX_BIND_TABLE, FX_CALL_BYTES, READ
        self.assertEqual((int(write['kind']), int(write['abi']), int(write['bytes']), int(write['flags']), hexint(write['address'])),
                         (1, 5, 0, 0, hexint(paths['write']['address'])))          # FX_BIND_FUNCTION, FX_CALL_AAPCS64
        self.assertEqual((hexint(write['address'])), 0x409B0000 + hexint(paths['handler_offset']))
        for b in bindings:
            self.assertEqual((int(b['version']), int(b['available']), int(b['reserved']), hexint(b['original'])), (1, 0, 0, 0))
        self.assertEqual((hexint(mask['capabilities']), hexint(write['capabilities'])), (1 << 21, 1 << 19))  # FX_SDK_BINDING, FX_SDK_NATIVE
        # a declared name must not collide with a binding the core already installs
        self.assertFalse({b['name'] for b in bindings} & stock_binding_names())
        # src/platform.c text(): a name is non-empty, NUL-terminated inside 64 bytes
        self.assertTrue(all(re.fullmatch(r'[a-z0-9_][a-z0-9._-]{0,62}', b['name']) for b in bindings), [b['name'] for b in bindings])

    def test_page_logic_through_the_mirror_transport(self):
        result, exe = self.mirror_driver()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = run([exe], timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('PASS:', result.stdout)

    def test_page_logic_through_the_real_core_dispatch(self):
        result, exe = self.core_driver()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = run([exe], timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('PASS:', result.stdout)

    def test_module_text_stays_inside_the_stock_han_vocabulary(self):
        rows = audit_sources([MODULE])
        data = json.loads(PERSIST.read_text(encoding='utf-8'))
        shown = {r['text'] for r in rows}
        # every Han string the page can show: the eleven stock names, the page title, both options, the status row and its texts
        for expected in ([row['label'] for row in data['rows']] +
                         ['单点AF拍摄对象侦测', '关闭', '开启', '状态', '功能未准备完成', '照片 ', ' / 视频 ']):
            self.assertIn(expected, shown)
        self.assertTrue(all(r['source'] == 'modules/sp_af/module.c' for r in rows))
        self.assertEqual({cp for r in rows for cp in r['unsupported_han']}, set())
        self.assertLessEqual(max(r['utf8_bytes_with_nul'] for r in rows), 48)
        self.assertLessEqual(max(r['utf16_units_with_nul'] for r in rows), 48)

    def test_final_bundle_combines_the_real_frontend(self):
        self.assertIsNotNone(build_z8_sp_af, 'host/build_z8_sp_af.py is missing')
        result = self.build_module()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        front = (BUILT['out'] / 'sp_af.wlm').read_bytes()
        holder = Path(tempfile.mkdtemp(prefix='sp-af-final-', dir=ROOT / 'build'))
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        manifest = build_z8_sp_af.build(FOUNDATION, VENDOR, holder / 'sp_af', LLVM, frontend=BUILT['out'] / 'sp_af.wlm')
        self.assertEqual(manifest['frontend'], dict(file='sp_af.wlm', bytes=len(front), sha256=hashlib.sha256(front).hexdigest(), id='sp_af'))
        bundle = (holder / 'sp_af/sp_af.wlm').read_bytes()
        self.assertEqual(manifest['wlm'], dict(file='sp_af.wlm', bytes=len(bundle), sha256=hashlib.sha256(bundle).hexdigest()))
        parsed = decode_bundle(bundle, module_id='sp_af', target=TARGET)
        self.assertEqual(parsed['frontend'], front)
        self.assertEqual((manifest['records']['image'], manifest['records']['hook'], manifest['records']['total']), (1, 17, 18))
        self.assertEqual(manifest['selector'], 128)
        self.assertEqual(manifest['entry'], '0x409b03e0')
        # the handler the frontend binds is the one the bundle places at slot + 0x4A0 (sp-af-arena.json)
        image = manifest['image'][0]
        self.assertEqual((image['address'], image['flag']), ('0x409b0000', 'EXEC'))


if __name__ == '__main__':
    unittest.main()
