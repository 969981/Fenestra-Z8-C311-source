"""Build the sp_af native component from the SP data files and pin the capsule it produces.

The builder assembles the slot IMAGE (relocated arena, component entry, write
handler, extracted engine gate, literal pool) and the 17 stock-side HOOKs from
the Task 3-5 data files plus the vendor bytes, validates them the way the
cold-retry3 admission and the FxNativePackEntry stage do, and encodes the
component and (with a frontend) the WLM v4 bundle.
"""
import hashlib
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
sys.path.insert(1, str(ROOT / 'tests'))

from wlm_bundle import decode_bundle
from wlm_native import compose_components, decode_component
from wlm_fixtures import frontend as fixture_frontend
from z8_native_arena import arena_profile
from z8_native_capsule import EXEC, HOOK, IMAGE, INSTRUCTION, decode
from z8_native_profile import STOCK_SHA256
from z8_wlm_v051_validation import PEER_ARENA, FOUNDATION_SHA, budget, validate_record

try:
    import build_z8_sp_af as builder
except ModuleNotFoundError as error:  # RED until the builder exists
    if error.name != 'build_z8_sp_af':
        raise
    builder = None

PATCHES = ROOT / 'host/data/sp-af-patches.json'
EXTRACTED = ROOT / 'host/data/sp-af-extracted.json'
SLOTMAP = ROOT / 'host/data/sp-af-slotmap.json'
ARENA = ROOT / 'host/data/sp-af-arena.json'
FOUNDATION = ROOT / 'inputs/cold-retry3-main.bin'
STOCK = ROOT / 'inputs/z8-c311-main.bin'
VENDOR = ROOT / 'vendor/SP-z8-spd-v36lite'
TOOLS = ROOT.parent.parent / 'tools'
LLVM = TOOLS / 'LLVM-19.1.5-Linux-X64/bin'
CATALOGS = sorted((ROOT / 'build').glob('*/catalog/all-owners-recipe.json'), key=lambda p: p.stat().st_mtime)
RELEASE = ROOT / 'build/release-check/FENESTRA'
PUBLISHED = ('card_wav', 'cube_lut', 'portrait_video')
# the other builders' SELECTOR constants, as their sources declare them (`1 << n`, or a plain literal such as 0x400)
PEER_SELECTORS = {'card_wav': ('build_z8_card_wav.py', 1 << 5), 'portrait_video': ('build_z8_portrait_video.py', 1 << 6),
                  'jpeg_lut': ('build_z8_jpeg_lut.py', 1 << 8), 'lut_preview': ('build_z8_lut_preview.py', 0x400)}
# the family components' selection bits and fixed slots (host/build_wlm_native_components.py BITS, SLOTS and
# the v0.5.1 SELECTORS of the published WLM set)
BITS = {'framing': 1, 'prores': 2, 'h265': 4, 'log_colour': 8, 'photo_tools': 16}
SHARED_SELECTORS = {'shared.locale': 2, 'shared.menu': 31, 'shared.quality': 6}
SLOTS = {'shared.movie': 0x408d0000, 'prores': 0x408e0000, 'h265': 0x408f0000,
         'log_colour': 0x40900000, 'framing': 0x40910000, 'photo_tools': 0x40920000, 'shared.locale': 0x40930000}
TARGET = bytes.fromhex(STOCK_SHA256)

SLOT = 0x409B0000
SLOT_SIZE = 0x10000
SELECTOR = 1 << 7
ENTRY_OFFSET = 0x3E0
ENTRY = SLOT + ENTRY_OFFSET
IMAGE_END = SLOT + 0x2110          # shim .. literal pool: the three slotmap pages
# the record coverage of the built component, merged: the IMAGE plus the 17 four-byte HOOKs
PEER_COVERAGE = [['0x403852c4', '0x403852c8'], ['0x4042c044', '0x4042c048'], ['0x409b0000', '0x409b2110'],
                 ['0x40db64b4', '0x40db64b8'], ['0x40dfc6b8', '0x40dfc6bc'], ['0x40dff688', '0x40dff68c'],
                 ['0x40e2cc14', '0x40e2cc18'], ['0x40e2f7e4', '0x40e2f7e8'], ['0x40e3e698', '0x40e3e69c'],
                 ['0x40f18ddc', '0x40f18de0'], ['0x40f18de8', '0x40f18dec'], ['0x40f2cb70', '0x40f2cb74'],
                 ['0x40f2cc68', '0x40f2cc6c'], ['0x40f2d450', '0x40f2d454'], ['0x40f2d7cc', '0x40f2d7d0'],
                 ['0x40f2ed7c', '0x40f2ed80'], ['0x40fdbc7c', '0x40fdbc80'], ['0x4102fee4', '0x4102fee8']]
# the relocated arena blob = IMAGE[:7600], so it includes the entry area [0x3E0, 0x500): the value moved with
# the Ruling U-4 seed reorder (dc7bf329… -> d765414f…); only the five seed words at +0x420..+0x434 changed
RELOCATED_BLOB_SHA256 = 'd765414fb2b23c4911196dd79ff2766c06514ae51869a932818d26733e4df7c9'
ARENA_SHA256 = '68f01f1cb9df467ce8a9a8d3dc25545c4d7c3fd85529c8fcf5ffb1fa07b0b86f'
MASK_BASE = 0x0A03D49D04
GATE_EXIT = 0x40F18DFC
PHOTO_TOOLS_WINDOW = (0x40990000, 0x409AFE68)   # 130,664 bytes, ends 408 bytes below the slot
EXTERNAL_BRANCHES = 35
NOP = 0xD503201F
BUILT = {}


def hexint(value):
    return int(value, 16) if isinstance(value, str) else value


def word(data, at):
    return int.from_bytes(data[at:at + 4], 'little')


def branch_at(va, w):
    """Absolute target of a B or BL word at va, else None."""
    if w & 0xFC000000 not in (0x14000000, 0x94000000):
        return None
    immediate = w & 0x3FFFFFF
    if immediate & 0x2000000:
        immediate -= 0x4000000
    return va + immediate * 4


def encode_branch(source, target):
    return (0x14000000 | (((target - source) // 4) & 0x3FFFFFF)).to_bytes(4, 'little')


def family_windows():
    """Every window of every built family recipe catalog: (begin, end, owner)."""
    windows = []
    for path in CATALOGS:
        for row in json.loads(path.read_text(encoding='utf-8'))['windows']:
            windows.append((hexint(row['address']), hexint(row['address']) + row['bytes'], row['owner']))
    return windows


def peer_windows():
    """Peer record coverage plus the whole-slot reservations, sp_af itself excluded.

    The record coverage is decoded from the published peer WLMs under build/release-check when that local
    build output exists; the reservations are the PEER_ARENA rows of host/z8_wlm_v051_validation.py."""
    windows = []
    if all((RELEASE / f'{name}.wlm').exists() for name in PUBLISHED):
        for name in PUBLISHED:
            bundle = decode_bundle((RELEASE / f'{name}.wlm').read_bytes(), module_id=name, target=TARGET)
            for component in bundle['components']:
                for variant in component['variants']:
                    capsule = decode_component(component['data'], target=TARGET, selection=variant['value'])['capsule']
                    windows += [(p.address, p.address + len(p.new), name) for p in decode(capsule)['patches']]
    windows += [(begin, end, name) for begin, end, name in PEER_ARENA if name != 'sp_af']
    return windows


def slot_windows():
    return [(begin, begin + 0x10000, name) for name, begin in SLOTS.items()]


def overlaps(begin, end, windows):
    return [(hex(a), hex(b), owner) for a, b, owner in windows if a < end and begin < b]


def merged_coverage(patches):
    """Merged record coverage as [[begin, end], ...]: adjacent and overlapping spans join."""
    runs = []
    for begin, end in sorted((p.address, p.address + len(p.new)) for p in patches):
        if runs and begin <= runs[-1][1]:
            runs[-1][1] = max(runs[-1][1], end)
        else:
            runs.append([begin, end])
    return [[hex(a), hex(b)] for a, b in runs]


def options(frontend=None):
    return dict(stock_path=STOCK if STOCK.is_file() else None, recipe=CATALOGS[-1] if CATALOGS else None,
                frontend=frontend)


class SpAfBuild(unittest.TestCase):
    """One build per option set, shared by every test; the outputs are read back from disk."""

    @classmethod
    def build(cls, key, **kwargs):
        if key not in BUILT:
            holder = Path(tempfile.mkdtemp(prefix=f'sp-af-build-{key}-', dir=ROOT / 'build'))
            try:
                BUILT[key] = builder.build(FOUNDATION, VENDOR, holder / 'out', LLVM, **kwargs)
            except BaseException:
                shutil.rmtree(holder, ignore_errors=True)
                raise
            BUILT[key + ':out'] = holder / 'out'
            cls.addClassCleanup(shutil.rmtree, holder, ignore_errors=True)
        return BUILT[key]

    def setUp(self):
        self.assertIsNotNone(builder, 'host/build_z8_sp_af.py is missing')
        for path in (FOUNDATION, VENDOR, LLVM):
            if not path.exists():
                self.skipTest(f'{path} missing (local inputs)')
        self.data = {name: json.loads(path.read_text(encoding='utf-8'))
                     for name, path in (('patches', PATCHES), ('extracted', EXTRACTED),
                                        ('slotmap', SLOTMAP), ('arena', ARENA))}
        self.manifest = self.build('a', **options())
        self.build('b', **options())
        self.out = BUILT['a:out']
        # .fnc is the composed capsule plan (the peer builders' convention); the component rides native/
        self.plan_bytes = (self.out / 'sp_af.fnc').read_bytes()
        self.component = (self.out / 'native' / 'sp_af.wnc').read_bytes()
        self.decoded = decode_component(self.component, target=TARGET, selection=SELECTOR)
        shape = lambda patches: [(p.kind, p.flags, p.address, p.old, p.new) for p in patches]
        self.assertEqual(shape(decode(self.plan_bytes)['patches']), shape(decode(self.decoded['capsule'])['patches']))
        self.plan = decode(self.decoded['capsule'])
        self.patches = self.plan['patches']
        self.image = [p for p in self.patches if p.kind == IMAGE]
        self.hooks = [p for p in self.patches if p.kind == HOOK]
        self.hook_at = {p.address: p for p in self.hooks}
        self.foundation = FOUNDATION.read_bytes()
        self.rows = {hexint(r['va']): r for r in self.data['patches']['patches']}
        self.rows[hexint(self.data['extracted']['gate_patch']['va'])] = self.data['extracted']['gate_patch']

    # --- determinism ---------------------------------------------------------
    def test_two_builds_are_byte_identical(self):
        self.assertEqual(self.plan_bytes, (BUILT['b:out'] / 'sp_af.fnc').read_bytes())
        self.assertEqual(self.component, (BUILT['b:out'] / 'native' / 'sp_af.wnc').read_bytes())
        self.assertEqual((self.out / 'module.json').read_bytes(), (BUILT['b:out'] / 'module.json').read_bytes())
        self.assertEqual(self.manifest, BUILT['b'])
        text = (self.out / 'module.json').read_text(encoding='utf-8')
        self.assertNotIn(str(ROOT), text, 'the manifest carries repository-relative paths only')
        self.assertNotIn(str(LLVM), text)

    # --- record composition --------------------------------------------------
    def test_record_count_matches_the_data_files(self):
        self.assertEqual(len(self.data['patches']['patches']), 16)
        self.assertEqual(self.data['extracted']['jump_table']['records'], [])
        self.assertEqual(self.data['extracted']['call_site_summary']['hooks'], 0)
        self.assertEqual({d['decision'] for d in self.data['extracted']['dispositions']}, {'drop'})
        self.assertEqual((len(self.image), len(self.hooks), len(self.patches)), (1, 17, 18))
        self.assertEqual(sorted(p.address for p in self.hooks), sorted(self.rows))
        self.assertEqual([p.kind for p in self.patches], [IMAGE] + [HOOK] * 17, 'IMAGE records precede every HOOK')
        self.assertEqual(self.patches, sorted(self.patches, key=lambda p: (p.kind, p.address)))
        self.assertEqual(self.manifest['records'], dict(image=1, hook=17, total=18))
        self.assertTrue(all(p.flags == INSTRUCTION and len(p.new) == 4 and len(p.old) == 4 for p in self.hooks))
        self.assertTrue(all(p.depends == 0xffffffff for p in self.patches), 'the component capsule carries no dependencies')

    def test_every_hook_reproduces_its_data_file_bytes(self):
        for address, patch in self.hook_at.items():
            row = self.rows[address]
            self.assertEqual(patch.old.hex(), row['old_hex'], hex(address))
            self.assertEqual(patch.new.hex(), row['new_hex'], hex(address))
            self.assertEqual(address - 0x40160000, hexint(row['file_offset']))

    def test_budget_stays_within_the_capsule_limits(self):
        measured = budget(self.patches, len(self.decoded['capsule']))
        self.assertLess(measured['records'], 1024)
        self.assertLess(measured['pages'], 1536)
        self.assertEqual(measured['write_bytes'], len(self.image[0].new) + 4 * 17)
        self.assertEqual(measured['fnc_bytes'], len(self.decoded['capsule']))
        self.assertEqual(self.manifest['budget'], measured)
        self.assertEqual({page for page in range(SLOT, IMAGE_END, 0x1000)}, {0x409B0000, 0x409B1000, 0x409B2000},
                         'the IMAGE spans exactly three pages')
        self.assertFalse(any(SLOT <= p.address < SLOT + SLOT_SIZE for p in self.hooks), 'no HOOK writes into the slot')

    # --- the IMAGE -----------------------------------------------------------
    def test_image_is_one_record_matching_the_slotmap(self):
        slotmap = self.data['slotmap']
        image = self.image[0]
        self.assertEqual((image.flags, image.address, len(image.new), len(image.old)), (EXEC, SLOT, 0x2110, 0x2110))
        regions = [(r['name'], hexint(r['offset']), hexint(r['offset']) + r['size']) for r in slotmap['regions']]
        for name, begin, end in regions:
            self.assertLess(begin, end, name)
            self.assertLessEqual(end, len(image.new), f'{name} leaves the IMAGE record')
        ordered = sorted(regions, key=lambda r: r[1])
        for (first, b1, e1), (second, b2, e2) in zip(ordered, ordered[1:]):
            self.assertLessEqual(e1, b2, f'{first} overlaps {second}')
        self.assertEqual(max(end for _, _, end in regions), len(image.new), 'the record ends at the last region')
        self.assertEqual([n for n, _, _ in ordered], ['shim', 'component_entry', 'write_handler', 'z9_slice',
                                                      'dualbox_stub', 'extracted_code', 'literal_pool'])
        image_rule = slotmap['image']
        self.assertEqual({k: image_rule[k] for k in ('records', 'begin', 'end', 'bytes', 'flag', 'pages')},
                         dict(records=1, begin='0x0', end='0x2110', bytes=0x2110, flag='EXEC', pages=3))
        self.assertTrue(image_rule['rule'].strip())
        self.assertEqual({hexint(p['page']) for p in slotmap['pages']}, {SLOT, SLOT + 0x1000, SLOT + 0x2000})
        self.assertTrue(all(p['flag'] == 'EXEC' for p in slotmap['pages']))

    def test_image_target_is_zero_in_the_foundation_and_stock(self):
        image = self.image[0]
        at = SLOT - 0x40160000
        self.assertEqual(self.foundation[at:at + SLOT_SIZE], bytes(SLOT_SIZE))
        self.assertEqual(image.old, bytes(len(image.new)))
        self.assertTrue(any(image.new), 'the record carries code')
        if STOCK.is_file():
            self.assertEqual(STOCK.read_bytes()[at:at + SLOT_SIZE], bytes(SLOT_SIZE))
        else:
            self.skipTest('stock image missing (local inputs)')

    def test_relocated_arena_keeps_every_external_target(self):
        arena = self.data['arena']
        image = self.image[0].new
        blob = image[:7600]
        self.assertEqual(hashlib.sha256(blob).hexdigest(), RELOCATED_BLOB_SHA256, 'Task 5 reference blob')
        vendor = (VENDOR / 'data/arena_v35.bin').read_bytes()
        self.assertEqual((len(vendor), hashlib.sha256(vendor).hexdigest()), (7600, ARENA_SHA256))
        self.assertEqual(arena['source']['sha256'], ARENA_SHA256)
        self.assertEqual(len(arena['branches']['reencode']), EXTERNAL_BRANCHES)
        for row in arena['branches']['reencode']:
            at = hexint(row['offset'])
            self.assertEqual(word(vendor, at), int(row['old_word'], 16), f'preimage at +{at:#x}')
            self.assertEqual(word(blob, at), int(row['new_word'], 16), f're-encoding at +{at:#x}')
            self.assertEqual(branch_at(SLOT + at, word(blob, at)), hexint(row['target']), f'target at +{at:#x}')
        # every other arena word is unchanged; inside the replaced area only the toggle stub differs
        changed = {at for at in range(0, 7600, 4) if blob[at:at + 4] != vendor[at:at + 4]}
        listed = {hexint(r['offset']) for r in arena['branches']['reencode']}
        nop = NOP.to_bytes(4, 'little')
        self.assertFalse(changed - listed - set(range(0x3E0, 0x500, 4)), 'a word outside the replaced area changed')
        self.assertEqual(vendor[0x454:0x500], nop * 43, 'the SP NOP fill after the toggle stub')
        self.assertEqual(blob[0x4C8:0x500], nop * 14, 'the fill after the write handler is NOP fill')
        self.assertEqual(word(blob, 0x260), 0x940000A8, 'the cross-segment BL into the Z9 slice keeps its encoding')
        self.assertEqual(branch_at(SLOT + 0x260, word(blob, 0x260)), SLOT + 0x500)

    def test_entry_handler_and_extracted_code_sit_at_their_slot_offsets(self):
        image = self.image[0].new
        arena = self.data['arena']
        init, handler = arena['init'], arena['write_handler']
        init_bin = (self.out / 'native' / 'init.bin').read_bytes()
        handler_bin = (self.out / 'native' / 'write_handler.bin').read_bytes()
        self.assertEqual((len(init_bin), len(handler_bin)), (init['size'], handler['size']))
        self.assertEqual(image[hexint(init['offset']):hexint(init['offset']) + init['size']], init_bin)
        self.assertEqual(image[hexint(handler['offset']):hexint(handler['offset']) + handler['size']], handler_bin)
        nop = NOP.to_bytes(4, 'little')
        for begin, end in ((0x490, 0x4A0), (0x4C8, 0x500)):
            self.assertEqual(image[begin:end], nop * ((end - begin) // 4), f'NOP fill {begin:#x}..{end:#x}')
        # the SP toggle stub is gone: its final branch into the dropped menu path is nowhere in the area
        self.assertNotIn((0x14357428).to_bytes(4, 'little'), image[0x3E0:0x500])
        self.assertNotIn((0xF2A81E9E).to_bytes(4, 'little'), image[0x3E0:0x500])
        # the extracted gate: source bytes from the big span, one re-encoded exit branch
        extracted = self.data['extracted']
        spans = json.loads((VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
        big = next(s for s in spans if int(s['file_offset'], 16) == hexint(extracted['source']['big_span']['file_offset']))
        raw = bytes.fromhex(big['bytes'])
        self.assertEqual(len(raw), hexint(extracted['source']['big_span']['length']))
        for segment in extracted['segments']:
            begin = hexint(segment['span_offset'])
            source = raw[begin:begin + hexint(segment['length'])]
            slot = hexint(segment['slot_offset'])
            expected = bytearray(source)
            for ref in segment['external_references']:
                at = hexint(ref['at'])
                self.assertEqual(branch_at(hexint(segment['va']) + at, word(source, at)), hexint(ref['sp_target']))
                self.assertEqual(ref['action'], 'reencode')
                expected[at:at + 4] = encode_branch(SLOT + slot + at, hexint(ref['target']))
            self.assertEqual(image[slot:slot + len(source)], bytes(expected), segment['name'])
        self.assertEqual(image[0x2104:0x2108], bytes(4), 'the alignment gap before the literal stays zero')
        self.assertEqual(image[0x1DB0:0x2000], bytes(0x250), 'the free span between the arena and the gate stays zero')

    def test_mask_base_literal_is_materialized_in_the_slot(self):
        image = self.image[0].new
        literal = self.data['extracted']['literals'][0]
        self.assertEqual((literal['name'], hexint(literal['value']), hexint(literal['slot_offset']), literal['size']),
                         ('mask_base', MASK_BASE, 0x2108, 8))
        self.assertEqual(image[0x2108:0x2110], b'\x04\x9d\xd4\x03\x0a\x00\x00\x00')
        self.assertEqual(int.from_bytes(image[0x2108:0x2110], 'little'), MASK_BASE)
        # the gate's LDR (literal) at +0xE4 reads PC+0x24, which is the slot literal
        ldr = word(image, 0x20E4)
        self.assertEqual(ldr, 0x5800012E)
        self.assertEqual(((ldr >> 5) & 0x7FFFF) * 4, hexint(literal['consumer']['displacement']))
        self.assertEqual(SLOT + 0x20E4 + ((ldr >> 5) & 0x7FFFF) * 4, SLOT + 0x2108)
        self.assertEqual(hexint(literal['consumer']['at']), 0xE4)
        # the gate exit branch returns to the stock function 0x40F18554
        self.assertEqual(branch_at(SLOT + 0x2100, word(image, 0x2100)), GATE_EXIT)

    # --- entry contract ------------------------------------------------------
    def test_capsule_entry_is_the_component_entry_inside_the_exec_image(self):
        arena = self.data['arena']
        self.assertEqual(self.plan['entry'], ENTRY)
        self.assertEqual(ENTRY, hexint(arena['init']['slot_address']))
        self.assertEqual(ENTRY, SLOT + hexint(self.data['slotmap']['rules']['component_entry_offset']))
        self.assertEqual(self.manifest['entry'], '0x409b03e0')
        # stage: the entry must be 4-byte aligned inside an EXEC IMAGE with four readable bytes
        self.assertEqual(ENTRY % 4, 0)
        self.assertTrue(any(p.flags & EXEC and p.address <= ENTRY and ENTRY + 4 <= p.address + len(p.new)
                            for p in self.image))
        # stage_exports: event, pending and context come from the entry code; the data file pins
        # them, and each must fall inside the same sealed IMAGE
        exports = arena['init']['abi']['exports']
        self.assertEqual((exports['abi'], exports['bytes'], exports['provider_count'], exports['symbol_count']),
                         (1, 56, 0, 0))
        image = self.image[0]
        for name in ('event', 'pending'):
            address = hexint(exports[name])
            self.assertEqual(address % 4, 0, name)
            self.assertTrue(image.address <= address and address + 4 <= image.address + len(image.new), name)
        context = hexint(exports['context'])
        self.assertTrue(image.address <= context < image.address + len(image.new))
        self.assertEqual(image.new[context - SLOT:context - SLOT + 4], bytes(4), 'the context word is zero')
        # the three ADR words of the entry unit resolve to exactly those addresses
        init_bin = (self.out / 'native' / 'init.bin').read_bytes()
        targets = []
        for at in range(0, len(init_bin) - 3, 4):
            w = word(init_bin, at)
            if w & 0x1F000000 == 0x10000000:
                offset = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                if offset & (1 << 20):
                    offset -= 1 << 21
                targets.append(ENTRY + at + offset)
        self.assertEqual(sorted(targets), sorted((hexint(exports['event']), hexint(exports['pending']), hexint(exports['context']))))

    # --- overlap and admission ---------------------------------------------
    def test_image_does_not_overlap_family_or_peer_windows(self):
        if not CATALOGS:
            self.skipTest('no built family recipe catalog under build/*/catalog')
        image = self.image[0]
        self.assertEqual(overlaps(image.address, image.address + len(image.new), family_windows()), [])
        self.assertEqual(overlaps(image.address, image.address + len(image.new), peer_windows()), [])
        self.assertEqual(overlaps(image.address, image.address + len(image.new), slot_windows()), [])
        self.assertEqual(overlaps(SLOT, SLOT + SLOT_SIZE, family_windows()), [], 'the whole 64 KiB slot is clear of family windows')
        self.assertEqual(overlaps(SLOT, SLOT + SLOT_SIZE, peer_windows()), [], 'the whole 64 KiB slot is clear of peer windows')
        self.assertEqual(overlaps(SLOT, SLOT + SLOT_SIZE, slot_windows()), [])
        owners = {(a, b) for a, b, _ in family_windows()}
        self.assertIn(PHOTO_TOOLS_WINDOW, owners, 'photo_tools P1 PS3 window missing from the catalogs')
        self.assertEqual(PHOTO_TOOLS_WINDOW[1] - PHOTO_TOOLS_WINDOW[0], 130664)
        self.assertEqual(SLOT - PHOTO_TOOLS_WINDOW[1], 408)
        self.assertEqual(self.manifest['recipe']['sha256'], hashlib.sha256(CATALOGS[-1].read_bytes()).hexdigest())

    def test_hooks_do_not_overlap_family_or_peer_targets(self):
        for patch in self.hooks:
            span = (patch.address, patch.address + len(patch.new))
            self.assertEqual(overlaps(*span, peer_windows()), [], hex(patch.address))
            self.assertEqual(overlaps(*span, slot_windows()), [], hex(patch.address))
            self.assertEqual(overlaps(*span, family_windows()), [], hex(patch.address))
        if not CATALOGS:
            self.skipTest('no built family recipe catalog under build/*/catalog')

    def test_every_record_passes_the_cold_retry3_admission(self):
        if not STOCK.is_file():
            self.skipTest('stock image missing (local inputs)')
        stock = STOCK.read_bytes()
        self.assertEqual(hashlib.sha256(stock).hexdigest(), STOCK_SHA256)
        self.assertEqual(hashlib.sha256(self.foundation).hexdigest(), FOUNDATION_SHA)
        for patch in self.patches:
            validate_record(patch, stock, self.foundation, candidate=True)
        self.assertEqual(sorted(self.manifest['hooks']), sorted(self.rows[r]['name'] for r in self.rows))

    def test_absence_applies_no_records(self):
        # without the sp_af selection bit the component has no variant to apply
        for selection in (0, SELECTOR - 1, 0x1FF ^ SELECTOR):
            with self.assertRaisesRegex(ValueError, 'no unique component variant'):
                decode_component(self.component, target=TARGET, selection=selection)
        plan, meta = compose_components([], target=TARGET, requires_id=self.decoded['requires_id'])
        self.assertIsNone(plan)
        self.assertEqual(meta, dict(selection=0, entries=[], components=[]))
        # the published peers compose without sp_af and never touch the slot
        if not all((RELEASE / f'{name}.wlm').exists() for name in PUBLISHED):
            self.skipTest('published release WLMs required')
        peers = []
        for name in PUBLISHED:
            bundle = decode_bundle((RELEASE / f'{name}.wlm').read_bytes(), module_id=name, target=TARGET)
            peers += [c['data'] for c in bundle['components']]
        plan, meta = compose_components(peers, target=TARGET, requires_id=self.decoded['requires_id'])
        self.assertEqual(meta['selection'] & SELECTOR, 0)
        self.assertFalse(any(SLOT <= q.address < SLOT + SLOT_SIZE for q in decode(plan)['patches']))

    def test_selector_128_is_unique(self):
        occupied = {name: bit for name, bit in BITS.items()}
        occupied.update({f'shared:{name}': mask for name, mask in SHARED_SELECTORS.items()})
        for name, (filename, declared) in PEER_SELECTORS.items():
            # each peer builder declares its constant on one line: `SELECTOR = 1 << n` or `SELECTOR = 0x400`
            source = (ROOT / 'host' / filename).read_text(encoding='utf-8')
            text = re.search(r'^SELECTOR = (.+)$', source, re.M).group(1).replace(' ', '')
            value = 1 << int(text[3:]) if text.startswith('1<<') else int(text, 0)
            self.assertEqual(value, declared, name)
            occupied[name] = value
        self.assertEqual(sorted(occupied.values()), [1, 2, 2, 4, 6, 8, 16, 31, 32, 64, 256, 1024])
        self.assertFalse(any(mask & SELECTOR for mask in occupied.values()))
        self.assertEqual((self.decoded['selector_bit'], self.decoded['rank'], self.decoded['version'], self.decoded['id']),
                         (SELECTOR, 97, 1, 'sp_af'))
        self.assertEqual([(v['mask'], v['value']) for v in self.decoded['variants']], [(SELECTOR, SELECTOR)])
        self.assertEqual(self.decoded['requires_id'], arena_profile()['requires_id'])

    def test_hook_targets_decode_into_the_slot(self):
        for name, offset in (('entry_S1_producer', 0x0), ('entry_S2_dualbox_E', 0x1D50), ('engine_gate_entry', 0x2000)):
            row = next(r for r in self.rows.values() if r['name'] == name)
            patch = self.hook_at[hexint(row['va'])]
            target = branch_at(patch.address, int.from_bytes(patch.new, 'little'))
            self.assertEqual(target, SLOT + offset, name)
            self.assertEqual(target, hexint(row['target']), name)
        self.assertEqual(sum(1 for p in self.hooks if branch_at(p.address, int.from_bytes(p.new, 'little')) is not None
                             and SLOT <= branch_at(p.address, int.from_bytes(p.new, 'little')) < SLOT + SLOT_SIZE), 3)

    # --- component, bundle and peer coverage --------------------------------
    def test_bare_build_has_no_wlm(self):
        bare = self.build('bare', **options())
        out = BUILT['bare:out']
        self.assertIsNone(bare['wlm'])
        self.assertIsNone(bare['frontend'])
        self.assertEqual(sorted(p.name for p in out.iterdir()), ['module.json', 'native', 'sp_af.fnc'])
        self.assertEqual((out / 'sp_af.fnc').read_bytes(), self.plan_bytes)
        self.assertEqual((out / 'native' / 'sp_af.wnc').read_bytes(), self.component)
        self.assertEqual(bare['component'], self.manifest['component'])
        self.assertEqual(bare['plan'], self.manifest['plan'])

    def test_frontend_combines_into_a_wlm_bundle(self):
        holder = BUILT['a:out'].parent / 'frontend'
        holder.mkdir(exist_ok=True)
        front = fixture_frontend()
        (holder / 'sp_af.wlm').write_bytes(front)
        (holder / 'module.json').write_text(json.dumps(dict(modules=[dict(id='sp_af', file='sp_af.wlm',
                                                                          sha256=hashlib.sha256(front).hexdigest(), bytes=len(front))])) + '\n')
        result = self.build('wlm', **options(frontend=holder / 'sp_af.wlm'))
        out = BUILT['wlm:out']
        wlm = (out / 'sp_af.wlm').read_bytes()
        self.assertEqual(result['wlm'], dict(file='sp_af.wlm', bytes=len(wlm), sha256=hashlib.sha256(wlm).hexdigest()))
        self.assertEqual(result['frontend'], dict(file='sp_af.wlm', bytes=len(front), sha256=hashlib.sha256(front).hexdigest(), id='sp_af'))
        self.assertEqual(json.loads((out / 'module.json').read_text(encoding='utf-8')), result)
        bundle = decode_bundle(wlm, module_id='sp_af', target=TARGET)
        self.assertEqual(bundle['frontend'], front)
        self.assertEqual([c['data'] for c in bundle['components']], [self.component])
        self.assertEqual([c['id'] for c in bundle['components']], ['sp_af'])
        plan, meta = compose_components([c['data'] for c in bundle['components']], target=TARGET, requires_id=self.decoded['requires_id'])
        composed = decode(plan)
        self.assertEqual([(p.kind, p.flags, p.address, p.old, p.new) for p in composed['patches']],
                         [(p.kind, p.flags, p.address, p.old, p.new) for p in self.patches])
        self.assertEqual((meta['entries'], meta['selection'], meta['components']), ([ENTRY], SELECTOR, ['sp_af']))
        # the composed plan records what the loader derives: the three entry hooks depend on the slot IMAGE
        image_index = next(i for i, p in enumerate(composed['patches']) if p.kind == IMAGE)
        for va in (0x40DFF688, 0x403852C4, 0x40F18DDC):
            self.assertEqual(next(p for p in composed['patches'] if p.address == va).depends, image_index)
        self.assertEqual(sum(1 for p in composed['patches'] if p.kind == HOOK and p.depends != 0xffffffff), 3)

    def test_frontend_validation_rejects_non_modules(self):
        holder = Path(tempfile.mkdtemp(prefix='sp-af-build-bad-', dir=ROOT / 'build'))
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        v1 = holder / 'v1.wlm'
        v1.write_bytes(fixture_frontend(version=1))
        with self.assertRaisesRegex(ValueError, 'v2/v3 service module'):
            self.build('bad-v1', **options(frontend=v1))
        corrupt = holder / 'corrupt.wlm'
        data = bytearray(fixture_frontend())
        data[-1] ^= 0xFF
        corrupt.write_bytes(bytes(data))
        with self.assertRaisesRegex(ValueError, 'checksum'):
            self.build('bad-corrupt', **options(frontend=corrupt))
        with self.assertRaisesRegex(ValueError, 'frontend'):
            self.build('bad-missing', **options(frontend=holder / 'missing.wlm'))
        # a frontend built for another id is refused when its sibling module.json names that id
        other = holder / 'other'
        other.mkdir()
        (other / 'sp_af.wlm').write_bytes(fixture_frontend())
        (other / 'module.json').write_text(json.dumps(dict(modules=[dict(id='card_wav', file='sp_af.wlm')])) + '\n')
        with self.assertRaisesRegex(ValueError, 'module id'):
            self.build('bad-id', **options(frontend=other / 'sp_af.wlm'))

    def test_manifest_shape(self):
        manifest = self.manifest
        self.assertEqual(manifest['schema'], 'fenestra.sp-af-build/v1')
        self.assertEqual((manifest['module'], manifest['selector'], manifest['slot'], manifest['limit'], manifest['entry']),
                         ('sp_af', SELECTOR, '0x409b0000', '0x409c0000', '0x409b03e0'))
        self.assertEqual(manifest['records'], dict(image=1, hook=17, total=18))
        self.assertEqual(manifest['component'], dict(file='native/sp_af.wnc', bytes=len(self.component),
                                                     sha256=hashlib.sha256(self.component).hexdigest()))
        self.assertEqual(manifest['plan'], dict(file='sp_af.fnc', bytes=len(self.plan_bytes),
                                                sha256=hashlib.sha256(self.plan_bytes).hexdigest()))
        self.assertIsNone(manifest['wlm'])
        self.assertIsNone(manifest['frontend'])
        self.assertEqual((manifest['foundation_sha256'], manifest['stock_sha256'], manifest['physical_qualified']),
                         (FOUNDATION_SHA, STOCK_SHA256, False))
        self.assertEqual(len(manifest['image']), 1)
        self.assertEqual((manifest['image'][0]['address'], manifest['image'][0]['bytes'], manifest['image'][0]['flag'],
                          manifest['image'][0]['pages'], manifest['image'][0]['sha256']),
                         ('0x409b0000', 0x2110, 'EXEC', 3, hashlib.sha256(self.image[0].new).hexdigest()))
        self.assertEqual(manifest['peer_coverage'], PEER_COVERAGE)
        self.assertEqual(manifest['native'], dict(init_sha256=hashlib.sha256((self.out / 'native' / 'init.bin').read_bytes()).hexdigest(),
                                                 write_handler_sha256=hashlib.sha256((self.out / 'native' / 'write_handler.bin').read_bytes()).hexdigest()))
        self.assertEqual(manifest['selectors'], dict(framing=1, prores=2, h265=4, log_colour=8, photo_tools=16,
                                                     **{'shared:shared.locale': 2, 'shared:shared.menu': 31, 'shared:shared.quality': 6},
                                                     card_wav=32, portrait_video=64, jpeg_lut=256, lut_preview=1024, sp_af=SELECTOR))

    def test_peer_coverage_matches_the_built_records(self):
        # the manifest's merged record coverage is the IMAGE plus the 17 HOOKs, and nothing else
        self.assertEqual(merged_coverage(self.patches), PEER_COVERAGE)
        self.assertEqual(len(PEER_COVERAGE), 18)
        self.assertEqual(PEER_COVERAGE[2], [hex(SLOT), hex(IMAGE_END)])
        self.assertTrue(all(int(b, 16) - int(a, 16) == 4 for a, b in PEER_COVERAGE if a != hex(SLOT)))
        # sp_af's own coverage stays clear of every other installed component's slot and record
        for begin, end in ((int(a, 16), int(b, 16)) for a, b in PEER_COVERAGE):
            self.assertEqual(overlaps(begin, end, peer_windows()), [], hex(begin))
            self.assertEqual(overlaps(begin, end, slot_windows()), [], hex(begin))

    def test_builder_rejects_a_wrong_foundation(self):
        holder = Path(tempfile.mkdtemp(prefix='sp-af-build-wrong-', dir=ROOT / 'build'))
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        wrong = holder / 'main.bin'
        data = bytearray(self.foundation)
        data[-1] ^= 0xFF
        wrong.write_bytes(bytes(data))
        with self.assertRaisesRegex(ValueError, 'cold-retry3'):
            builder.build(wrong, VENDOR, holder / 'out', LLVM)
        self.assertFalse((holder / 'out').exists(), 'a rejected build leaves no output directory')

    def test_builder_rejects_foreign_windows_overlapping_its_records(self):
        holder = Path(tempfile.mkdtemp(prefix='sp-af-build-window-', dir=ROOT / 'build'))
        self.addCleanup(shutil.rmtree, holder, ignore_errors=True)
        for address, label in ((0x409B2000, 'fake slot'), (0x40DFF688, 'fake hook'), (0x409B8000, 'fake free')):
            recipe = holder / f'{address:#x}.json'
            recipe.write_text(json.dumps(dict(windows=[dict(address=hex(address), bytes=4, owner=label)])) + '\n')
            with self.assertRaisesRegex(ValueError, label):
                builder.build(FOUNDATION, VENDOR, holder / f'{address:#x}' / 'out', LLVM, **dict(options(), recipe=recipe))
            self.assertFalse((holder / f'{address:#x}' / 'out').exists())
        # a window elsewhere in the family area passes and is recorded
        recipe = holder / 'clear.json'
        recipe.write_text(json.dumps(dict(windows=[dict(address='0x409a0000', bytes=16, owner='photo_tools')])) + '\n')
        result = builder.build(FOUNDATION, VENDOR, holder / 'clear' / 'out', LLVM, **dict(options(), recipe=recipe))
        self.assertEqual((result['recipe']['sha256'], result['recipe']['windows']), (hashlib.sha256(recipe.read_bytes()).hexdigest(), 1))
        self.assertEqual(result['component'], self.manifest['component'])


if __name__ == '__main__':
    unittest.main()
