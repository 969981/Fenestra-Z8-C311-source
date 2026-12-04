"""Pin the SP single-point detection engine decomposition and the slot layout contract."""
import array
import difflib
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
from z8_wlm_v051_validation import PEER_ARENA

EXTRACTED = ROOT / 'host' / 'data' / 'sp-af-extracted.json'
SLOTMAP = ROOT / 'host' / 'data' / 'sp-af-slotmap.json'
DOC = ROOT / 'docs' / 'plugins' / 'sp_af-addresses.md'
VENDOR = ROOT / 'vendor' / 'SP-z8-spd-v36lite' / 'data'
LOCK = ROOT / 'vendor' / 'SP-z8-spd-v36lite.lock.json'
STOCK = ROOT / 'inputs' / 'z8-c311-main.bin'
FOUNDATION = ROOT / 'inputs' / 'cold-retry3-main.bin'
CATALOGS = sorted((ROOT / 'build').glob('*/catalog/all-owners-recipe.json'))
PEERS = ROOT / 'host' / 'data' / 'peer-destinations-v051.json'

EXTRACTED_SCHEMA = 'fenestra.sp-af-extracted/v1'
SLOTMAP_SCHEMA = 'fenestra.sp-af-slotmap/v1'
SLOT = 0x409B0000
SLOT_SIZE = 0x10000
# The rearranged region is the whole big span: the stock dispatcher 0x40F3911C..0x40F433EC.
REGION_BEGIN = 0x40F3911C
REGION_END = 0x40F433EC
SPAN_OFFSET = 0xDD911C
JUMP_TABLE_VA = 0x44EC94B0
JUMP_TABLE_ENTRIES = 1448
SP_MAIN_SHA256 = '84c9b6f66dcd33dacfe89fe98ca61249df79e88c8d6b01cbdab727ac73df493f'
MASK_BASE = 0x0A03D49D04
GATE_VA = 0x40F41100
GATE_PATCH_VA = 0x40F18DDC
GATE_EXIT_VA = 0x40F18DFC
TEMPLATE_VA = 0x44ECB668
TEMPLATE_SP_COPY = 0x4327A9C0
TEMPLATE_HANDLERS = (0x40F3AA8C, 0x40F3C600, 0x40F3C62C, 0x40F3C658, 0x40F3C684)
DISPOSITION_SPANS = ('0x4d36070', '0x4bf4fe8')
# Stock materializes the AF cache base 0xA02A616B0 into x1 with four words; SP folds the chain
# into one LDR (literal) that reads the pool at 0x40F41028. The four words may interleave with
# other instructions, so only the first word pairs with the LDR and the other three are dropped.
CHAIN_FIRST = 0xD282D601
CHAIN_REST = (0xF2A054C1, 0xF2C00141, 0xF2E00001)
SP_POOL = 0x40F41028
SP_FUNCTION_END = 0x40F41028
STOCK_EPILOGUE = 0x40F433E0
SP_EPILOGUE = 0x40F4101C
TABLE_BASE_STOCK = 0x40F3AA74
TABLE_BASE_SP = 0x40F3A8D0
CODE_SITE_DISPOSITIONS = ('stock_equivalent_no_hook', 'hook_to_slot')


def hexint(text):
    return int(text, 16) if isinstance(text, str) else text


def word(img, va):
    return int.from_bytes(img[va - BASE:va - BASE + 4], 'little')


def qword(img, va):
    return int.from_bytes(img[va - BASE:va - BASE + 8], 'little')


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


# --- pure decoders; test_decoders_agree_with_capstone cross-checks them ---
def is_b(w):       return (w & 0xFC000000) == 0x14000000
def is_bl(w):      return (w & 0xFC000000) == 0x94000000
def is_bcond(w):   return (w & 0xFF000010) == 0x54000000
def is_cbz(w):     return (w & 0x7E000000) in (0x34000000, 0x35000000)
def is_tbz(w):     return (w & 0x7E000000) in (0x36000000, 0x37000000)
def is_adr(w):     return (w & 0x1F000000) == 0x10000000
def is_adrp(w):    return (w & 0x1F000000) == 0x90000000
def is_ldr_lit(w): return (w & 0x3B000000) == 0x18000000
def is_movk(w):    return (w & 0x7F800000) == 0x72800000


def branch_class(w):
    """Branch identity without the target: mnemonic plus the condition or register fields."""
    if is_b(w):     return 'b'
    if is_bl(w):    return 'bl'
    if is_bcond(w): return ('bcond', w & 0xF)
    if is_cbz(w):   return ('cbz' if not (w >> 24) & 1 else 'cbnz', (w >> 5) & 0x1F)
    if is_tbz(w):   return ('tbz' if not (w >> 24) & 1 else 'tbnz', (w >> 19) & 0x1F)
    return None


def pc_target(w, va):
    """Absolute target of a PC-relative or literal instruction word, else None."""
    if is_b(w) or is_bl(w):
        return va + signed(w & 0x3FFFFFF, 26) * 4
    if is_bcond(w) or is_cbz(w):
        return va + signed((w >> 5) & 0x7FFFF, 19) * 4
    if is_tbz(w):
        return va + signed((w >> 5) & 0x3FFF, 14) * 4
    if is_adr(w) or is_adrp(w):
        offset = signed((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
        return va + offset if is_adr(w) else (va & ~0xFFF) + (offset << 12)
    if is_ldr_lit(w):
        return va + signed((w >> 5) & 0x7FFFF, 19) * 4
    return None


def mov_imm(w):
    """(sf, opc: 0 MOVN 2 MOVZ 3 MOVK, hw, imm16, rd)."""
    return (w >> 31) & 1, (w >> 29) & 3, (w >> 21) & 3, (w >> 5) & 0xFFFF, w & 0x1F


def chain_value(words):
    """Value left in the register by a MOVZ/MOVN plus MOVK chain of (opc, hw, imm16)."""
    value = None
    for opc, hw, imm in words:
        if opc == 2:
            value = imm << (16 * hw)
        elif opc == 0:
            value = (~imm & 0xFFFF) << (16 * hw)
        elif value is None:
            return None
        else:
            mask = 0xFFFF << (16 * hw)
            value = (value & ~mask) | (imm << (16 * hw))
    return value


def x9_base(img, br_va):
    """Table base in x9 at a `br x8` site: the MOVZ/MOVK chain into x9 before it."""
    chain = []
    va = br_va
    while not ((word(img, va) & 0x7F800000) == 0x52800000 and word(img, va) & 0x1F == 9):
        va -= 4
    for a in range(va, br_va + 1, 4):
        w = word(img, a)
        if (w & 0x7F800000) in (0x52800000, 0x72800000, 0x12800000) and w & 0x1F == 9:
            chain.append(mov_imm(w)[1:4])
    return chain_value(chain)


def build_sp(stock):
    """Rebuild the SP v36-lite image the way the upstream build script layers it."""
    img = bytearray(stock)
    spans = json.loads((VENDOR / 'af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
    for span in spans:
        offset = int(span['file_offset'], 16)
        data = bytes.fromhex(span['bytes'])
        img[offset:offset + len(data)] = data
    hooks = json.loads((VENDOR / 'core-lite-hooks.json').read_text(encoding='utf-8'))
    core = (VENDOR / 'core_lite.bin').read_bytes()
    begin = int(hooks['code_begin'], 16)
    img[begin - BASE:begin - BASE + len(core)] = core
    for hook in hooks['hooks']:
        va = int(hook['va'], 16)
        img[va - BASE:va - BASE + 4] = bytes.fromhex(hook['after'])
    arena = (VENDOR / 'arena_v35.bin').read_bytes()
    img[0x401E4000 - BASE:0x401E4000 - BASE + len(arena)] = arena
    for patch in json.loads((VENDOR / 'patches-lite.json').read_text(encoding='utf-8'))['patches']:
        va = int(patch['va'], 16)
        old, new = bytes.fromhex(patch['old_hex']), bytes.fromhex(patch['new_hex'])
        if bytes(img[va - BASE:va - BASE + len(old)]) not in (old, new):
            raise AssertionError('vendor patch preimage differs: ' + patch['name'])
        img[va - BASE:va - BASE + len(old)] = new
    return bytes(img), spans


def align_dispatcher(stock, sp):
    """Instruction-level alignment of the compacted SP dispatcher against the stock one.

    Returns (map, report); map sends a stock instruction address to its SP counterpart.
    """
    st = [word(stock, va) for va in range(REGION_BEGIN, REGION_END, 4)]
    sw = [word(sp, va) for va in range(REGION_BEGIN, SP_FUNCTION_END, 4)]
    stock_keys, kept = [], []
    for index, w in enumerate(st):
        if w in CHAIN_REST:
            continue
        cls = branch_class(w)
        stock_keys.append(('fold', 1, 1) if w == CHAIN_FIRST else (cls if cls is not None else ('w', w)))
        kept.append(index)
    sp_keys = []
    for w in sw:
        cls = branch_class(w)
        sp_keys.append(('fold', (w >> 30) & 1, w & 0x1F) if is_ldr_lit(w) else (cls if cls is not None else ('w', w)))
    matcher = difflib.SequenceMatcher(a=stock_keys, b=sp_keys, autojunk=False)
    pairs = {}
    for a, b, size in matcher.get_matching_blocks():
        for t in range(size):
            pairs[REGION_BEGIN + 4 * kept[a + t]] = REGION_BEGIN + 4 * (b + t)
    mapped_sp = set(pairs.values())
    unmatched_stock = [REGION_BEGIN + 4 * i for i in range(len(st))
                       if REGION_BEGIN + 4 * i not in pairs and st[i] not in CHAIN_REST]
    unmatched_sp = [REGION_BEGIN + 4 * j for j in range(len(sw)) if REGION_BEGIN + 4 * j not in mapped_sp]
    folds = sum(1 for s, p in pairs.items() if is_ldr_lit(word(sp, p)))
    report = {'stock_words': len(st), 'sp_words': len(sw), 'matched': len(pairs), 'folds': folds,
              'unmatched_stock': unmatched_stock, 'unmatched_sp': unmatched_sp}
    return pairs, report


def scan_branches_into_region(img, begin, end):
    """Every B/BL word outside [begin, end) whose target lies inside it."""
    words = array.array('I')
    words.frombytes(img[:len(img) // 4 * 4])
    hits = []
    for index, w in enumerate(words):
        top = w & 0xFC000000
        if top != 0x14000000 and top != 0x94000000:
            continue
        va = BASE + 4 * index
        if begin <= va < end:
            continue
        target = va + signed(w & 0x3FFFFFF, 26) * 4
        if begin <= target < end:
            hits.append((va, 'b' if top == 0x14000000 else 'bl', target))
    return hits


def undecodable_words(img, va, md, half=0x40):
    """Count of words around va that capstone cannot decode; data regions have many, code none."""
    bad = 0
    for x in range(va - half, va + half, 4):
        if not list(md.disasm(word(img, x).to_bytes(4, 'little'), x)):
            bad += 1
    return bad


def nodes(node):
    """Every dict inside a JSON tree, including the root."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from nodes(value)
    elif isinstance(node, list):
        for value in node:
            yield from nodes(value)


def leaves(node, path=''):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from leaves(value, path + '/' + key)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from leaves(value, path + '[' + str(i) + ']')
    else:
        yield path, node


class SpAfExtraction(unittest.TestCase):
    def setUp(self):
        self.assertTrue(EXTRACTED.is_file(), f'{EXTRACTED.relative_to(ROOT)} is missing')
        self.data = json.loads(EXTRACTED.read_text(encoding='utf-8'))

    def images(self):
        if not (STOCK.is_file() and VENDOR.is_dir()):
            self.skipTest('stock image or vendor snapshot missing (local inputs)')
        stock = STOCK.read_bytes()
        self.assertEqual(hashlib.sha256(stock).hexdigest(), STOCK_SHA256)
        sp, spans = build_sp(stock)
        self.assertEqual(hashlib.sha256(sp).hexdigest(), SP_MAIN_SHA256)
        self.assertEqual(self.data['target']['sp_main_sha256'], SP_MAIN_SHA256)
        return stock, sp, spans

    def capstone(self):
        if importlib.util.find_spec('capstone') is None:
            self.skipTest('capstone is not installed')
        import capstone
        return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

    def test_schema_sources_and_slot(self):
        self.assertEqual(self.data['schema'], EXTRACTED_SCHEMA)
        self.assertEqual(hexint(self.data['slot']), SLOT)
        self.assertEqual(self.data['target']['stock_main_sha256'], STOCK_SHA256)
        self.assertEqual(self.data['target']['foundation_main_sha256'], FOUNDATION_SHA)
        self.assertEqual(self.data['target']['base'], '0x%x' % BASE)
        self.assertEqual(hexint(self.data['rearranged_region']['begin']), REGION_BEGIN)
        self.assertEqual(hexint(self.data['rearranged_region']['end']), REGION_END)
        big = self.data['source']['big_span']
        self.assertEqual((hexint(big['file_offset']), hexint(big['va']), hexint(big['length'])),
                         (SPAN_OFFSET, REGION_BEGIN, REGION_END - REGION_BEGIN))
        table = self.data['source']['jump_table_span']
        self.assertEqual((hexint(table['file_offset']), hexint(table['va']), table['entries']),
                         (JUMP_TABLE_VA - BASE, JUMP_TABLE_VA, JUMP_TABLE_ENTRIES))
        if LOCK.is_file():
            lock = json.loads(LOCK.read_text(encoding='utf-8'))
            self.assertEqual(self.data['source']['spans_sha256'],
                             lock['files']['data/af0447-spans-lite.json']['sha256'])

    def test_decoders_agree_with_capstone(self):
        md = self.capstone()
        if not STOCK.is_file():
            self.skipTest('stock image missing')
        stock = STOCK.read_bytes()
        checked = 0
        for va in range(REGION_BEGIN, REGION_END, 4):
            w = word(stock, va)
            decoded = list(md.disasm(w.to_bytes(4, 'little'), va))
            if not decoded:
                continue
            ins = decoded[0]
            if ins.mnemonic in ('b', 'bl', 'cbz', 'cbnz', 'tbz', 'tbnz', 'adr', 'adrp') or ins.mnemonic.startswith('b.'):
                self.assertEqual(pc_target(w, va), int(ins.op_str.split(', ')[-1].lstrip('#'), 16), hex(va))
                checked += 1
        self.assertGreater(checked, 2000)

    def test_segment_is_the_engine_gate_with_the_mask_literal(self):
        segments = self.data['segments']
        self.assertEqual([s['name'] for s in segments], ['engine_gate'])
        gate = segments[0]
        self.assertEqual(hexint(gate['va']), GATE_VA)
        self.assertEqual(hexint(gate['span_file_offset']), SPAN_OFFSET)
        self.assertEqual(hexint(gate['span_offset']), GATE_VA - REGION_BEGIN)
        self.assertEqual(hexint(gate['slot_offset']), 0x2000)
        self.assertEqual(gate['verdict'], 'not_equivalent_new_code')
        # code runs to the exit branch at 0x40F41200 inclusive; the literal is materialized apart
        self.assertEqual(hexint(gate['length']), 0x104)
        literal = self.data['literals']
        self.assertEqual(len(literal), 1)
        self.assertEqual(literal[0]['name'], 'mask_base')
        self.assertEqual(hexint(literal[0]['value']), MASK_BASE)
        self.assertEqual(hexint(literal[0]['slot_offset']), 0x2108)
        self.assertEqual(hexint(literal[0]['sp_va']), 0x40F41208)
        self.assertEqual((literal[0]['consumer']['segment'], hexint(literal[0]['consumer']['at'])), ('engine_gate', 0xE4))
        stock, sp, spans = self.images()
        self.assertEqual(qword(sp, 0x40F41208), MASK_BASE, 'the SP literal carries the registered mask base')
        self.assertNotEqual(qword(stock, 0x40F41208), MASK_BASE, 'stock has no mask base here')
        loads = [va for va in range(GATE_VA, GATE_VA + hexint(gate['length']), 4) if is_ldr_lit(word(sp, va))]
        self.assertEqual(loads, [0x40F411E4])
        self.assertEqual(pc_target(word(sp, 0x40F411E4), 0x40F411E4), 0x40F41208)
        self.assertEqual(word(sp, 0x40F41200 + 4), 0xD503201F, 'a NOP separates the code from the literal')

    def test_segment_references_resolve_inside_the_slot_or_outside_the_region(self):
        stock, sp, spans = self.images()
        gate = self.data['segments'][0]
        base, length = hexint(gate['va']), hexint(gate['length'])
        slot_base = SLOT + hexint(gate['slot_offset'])
        literal_slot = SLOT + hexint(self.data['literals'][0]['slot_offset'])
        external = {hexint(r['at']): r for r in gate['external_references']}
        internal = literals = 0
        listed = []
        for offset in range(0, length, 4):
            w = word(sp, base + offset)
            target = pc_target(w, base + offset)
            if target is None:
                continue
            if is_ldr_lit(w):
                # the builder materializes the literal at the recorded slot offset; the load keeps
                # its PC-relative displacement, so its slot target must be that offset
                displacement = target - (base + offset)
                self.assertEqual(slot_base + offset + displacement, literal_slot)
                literals += 1
                continue
            relative = target - base
            if 0 <= relative < length:
                self.assertTrue(SLOT <= slot_base + relative < SLOT + SLOT_SIZE)
                internal += 1
            else:
                self.assertIn(offset, external, f'unlisted external reference at segment offset {offset:#x}')
                self.assertEqual(hexint(external[offset]['sp_target']), target)
                self.assertFalse(REGION_BEGIN <= target < REGION_END, 'external target inside the rearranged region')
                self.assertEqual(external[offset]['action'], 'reencode')
                # after relocation the builder re-encodes the branch from the slot position
                new = branch_word(slot_base + offset, hexint(external[offset]['target']), linked=is_bl(w))
                self.assertEqual(branch_target(slot_base + offset, int.from_bytes(new, 'little')),
                                 hexint(external[offset]['target']))
                listed.append(offset)
        self.assertEqual(sorted(external), listed)
        self.assertEqual((literals, internal), (1, 25))
        self.assertEqual(listed, [0x100])
        self.assertEqual(hexint(external[0x100]['target']), GATE_EXIT_VA)

    def test_gate_patch_decodes_to_a_branch_into_the_slot(self):
        patch = self.data['gate_patch']
        self.assertEqual((hexint(patch['va']), hexint(patch['file_offset']), patch['width'], patch['kind']),
                         (GATE_PATCH_VA, GATE_PATCH_VA - BASE, 4, 'INSTRUCTION'))
        old, new = bytes.fromhex(patch['old_hex']), bytes.fromhex(patch['new_hex'])
        self.assertEqual(int.from_bytes(old, 'little'), 0x7100341F)
        self.assertEqual(hexint(patch['old_word']), 0x7100341F)
        self.assertEqual(int.from_bytes(new, 'little'), hexint(patch['new_word']))
        self.assertTrue(is_b(int.from_bytes(new, 'little')), 'the new word must be an unconditional B')
        target = branch_target(GATE_PATCH_VA, int.from_bytes(new, 'little'))
        self.assertEqual(target, SLOT + hexint(self.data['segments'][0]['slot_offset']))
        self.assertEqual(new, branch_word(GATE_PATCH_VA, target))
        md = self.capstone()
        (ins,) = list(md.disasm(new, GATE_PATCH_VA))
        self.assertEqual((ins.mnemonic, ins.op_str), ('b', '#0x%x' % target))
        self.assertEqual(patch['new'], f'{ins.mnemonic} {ins.op_str}')
        (ins,) = list(md.disasm(old, GATE_PATCH_VA))
        self.assertEqual((ins.mnemonic, ins.op_str), ('cmp', 'w0, #0xd'))
        self.assertEqual(patch['old'], f'{ins.mnemonic} {ins.op_str}')
        if FOUNDATION.is_file():
            image = FOUNDATION.read_bytes()
            self.assertEqual(hashlib.sha256(image).hexdigest(), FOUNDATION_SHA)
            offset = GATE_PATCH_VA - BASE
            self.assertEqual(image[offset:offset + 4], old, 'the preimage must hold on the foundation')
            self.assertEqual(image[SLOT - BASE:SLOT - BASE + SLOT_SIZE], bytes(SLOT_SIZE), 'the slot must be blank')

    def test_call_sites_cover_the_stock_scan_and_carry_dispositions(self):
        sites = self.data['call_sites']
        self.assertEqual(len(sites), 25)
        self.assertEqual(len({s['va'] for s in sites}), 25)
        self.assertEqual(self.data['call_site_summary']['bit_pattern_hits'], 25)
        allowed = set(CODE_SITE_DISPOSITIONS) | {'not_code_data_word'}
        extracted = {hexint(s['va']) for s in self.data['segments']}
        for site in sites:
            self.assertIn(site['disposition'], allowed, site['va'])
            self.assertTrue(site['purpose'].strip(), site['va'])
            self.assertEqual(site['va'], '0x%x' % hexint(site['va']))
            if site['disposition'] == 'hook_to_slot':
                self.assertIn(hexint(site['target']), extracted, 'a hook needs an extracted target')
                self.assertLess(hexint(site['slot_offset']), SLOT_SIZE)
            else:
                self.assertNotIn('slot_offset', site)
        if not STOCK.is_file():
            self.skipTest('stock image missing (local input inputs/z8-c311-main.bin)')
        stock = STOCK.read_bytes()
        hits = scan_branches_into_region(stock, REGION_BEGIN, REGION_END)
        self.assertEqual(len(hits), 25)
        self.assertEqual(set(hits), {(hexint(s['va']), s['kind'], hexint(s['target'])) for s in sites})

    def test_call_site_code_words_are_code_and_data_words_are_data(self):
        md = self.capstone()
        if not STOCK.is_file():
            self.skipTest('stock image missing')
        stock = STOCK.read_bytes()
        code = [s for s in self.data['call_sites'] if s['disposition'] != 'not_code_data_word']
        data = [s for s in self.data['call_sites'] if s['disposition'] == 'not_code_data_word']
        self.assertEqual((len(code), len(data)), (3, 22))
        self.assertEqual((self.data['call_site_summary']['code_sites'], self.data['call_site_summary']['data_words']), (3, 22))
        self.assertEqual(self.data['call_site_summary']['hooks'], 0)
        for site in code:
            va = hexint(site['va'])
            self.assertEqual(undecodable_words(stock, va, md), 0, site['va'])
            w = word(stock, va)
            self.assertEqual('b' if is_b(w) else 'bl', site['kind'])
            self.assertEqual(pc_target(w, va), hexint(site['target']))
            # every code site enters the stock dispatcher, which stays in place: no hook needed
            self.assertEqual(hexint(site['target']), REGION_BEGIN)
            self.assertEqual(site['disposition'], 'stock_equivalent_no_hook')
        self.assertEqual(self.data['dispatcher']['decision'], 'revert_to_stock')
        for site in data:
            self.assertGreaterEqual(undecodable_words(stock, hexint(site['va']), md), 9, site['va'])

    def test_dispatcher_alignment_is_total_except_the_table_base(self):
        stock, sp, spans = self.images()
        pairs, report = align_dispatcher(stock, sp)
        recorded = self.data['dispatcher']['alignment']
        self.assertEqual((report['stock_words'], report['sp_words'], report['matched'], report['folds']),
                         (recorded['stock_words'], recorded['sp_words'], recorded['matched'], recorded['folds']))
        exception = self.data['dispatcher']['exceptions']
        self.assertEqual(len(exception), 1)
        self.assertEqual([hex(v) for v in report['unmatched_stock']], exception[0]['stock_words'])
        self.assertEqual([hex(v) for v in report['unmatched_sp']], exception[0]['sp_words'])
        self.assertEqual((exception[0]['stock_words'][0], exception[0]['sp_words'][0]), ('0x40f3aa74', '0x40f3a8d0'))
        # the exception: the template dispatch reads SP's ROM copy instead of the RAM template
        self.assertEqual(x9_base(stock, 0x40F3AA88), 0xA02A60668)
        self.assertEqual(x9_base(sp, 0x40F3A8E4), 0x4327A9C0)
        self.assertEqual(exception[0]['kind'], 'table_base')
        self.assertEqual(self.data['dispatcher']['decision'], 'revert_to_stock')
        # every matched branch keeps its target through the map, every fold reads the one pool
        counts = {'identical': 0, 'fold': 0, 'b': 0, 'bl': 0, 'bcond': 0}
        for s, p in pairs.items():
            ws, wp = word(stock, s), word(sp, p)
            if ws == wp:
                counts['identical'] += 1
                continue
            if is_ldr_lit(wp):
                self.assertEqual(pc_target(wp, p), SP_POOL)
                self.assertEqual(qword(sp, SP_POOL), 0xA02A616B0)
                counts['fold'] += 1
                continue
            self.assertIsNotNone(branch_class(ws), hex(s))
            self.assertEqual(branch_class(ws), branch_class(wp), hex(s))
            counts[branch_class(ws) if isinstance(branch_class(ws), str) else 'bcond'] += 1
            ts, tp = pc_target(ws, s), pc_target(wp, p)
            self.assertEqual(pairs.get(ts, ts), tp, hex(s))
        self.assertEqual(counts, {'identical': 5354, 'fold': 763, 'b': 923, 'bl': 859, 'bcond': 229})
        self.assertEqual(self.data['dispatcher']['alignment']['mismatches'], 0)
        # 39 jump-table dispatch sites; the template one is the only base that differs
        sites = [va for va in range(REGION_BEGIN, REGION_END, 4) if word(stock, va) == 0xD61F0100]
        self.assertEqual(len(sites), 39)
        differing = [va for va in sites if x9_base(stock, va) != x9_base(sp, pairs[va])]
        self.assertEqual(differing, [0x40F3AA88])

    def test_jump_table_records_only_nonequivalent_entries(self):
        stock, sp, spans = self.images()
        table = self.data['jump_table']
        self.assertEqual(table['records'], [], 'every SP entry is a move of stock code: no record')
        self.assertTrue(table['merge_rule'].strip())
        self.assertTrue(table['record_rule'].strip())
        pairs, report = align_dispatcher(stock, sp)
        differing = equivalent = template = same = 0
        targets = set()
        for index in range(JUMP_TABLE_ENTRIES):
            va = JUMP_TABLE_VA + 8 * index
            s, p = qword(stock, va), qword(sp, va)
            if s == p:
                same += 1
                continue
            differing += 1
            if TEMPLATE_VA <= va < TEMPLATE_VA + 40:
                template += 1
                self.assertFalse(REGION_BEGIN <= p < SP_FUNCTION_END, 'a template entry must not point at code')
                continue
            self.assertTrue(REGION_BEGIN <= p < SP_FUNCTION_END, hex(va))
            self.assertEqual(pairs.get(s), p, f'entry {index} does not move its stock handler one to one')
            equivalent += 1
            targets.add(p)
        self.assertEqual((differing, equivalent, template, same), (1446, 1441, 5, 2))
        self.assertEqual(len(targets), 803)
        summary = (table['entries_differing_from_stock'], table['entries_to_compacted_handlers'],
                   table['distinct_handler_targets'], table['entries_equivalent_by_alignment'],
                   table['template_entries_not_ported'], table['entries_same_as_stock'], table['template_rewrite_words'])
        self.assertEqual(summary, (1446, 1441, 803, 1441, 5, 2, 6))
        words = sum(1 for k in range(2 * JUMP_TABLE_ENTRIES)
                    if word(stock, JUMP_TABLE_VA + 4 * k) != word(sp, JUMP_TABLE_VA + 4 * k))
        self.assertEqual(words, 1447)
        for record in table['records']:
            self.assertNotEqual(record['stock'], record['new'])
            self.assertTrue(record['new'] == record['stock'] or SLOT <= hexint(record['new']) < SLOT + SLOT_SIZE)

    def test_template_handlers_all_equivalent(self):
        handlers = self.data['template']['handlers']
        self.assertEqual([hexint(h['stock']) for h in handlers], list(TEMPLATE_HANDLERS))
        stock, sp, spans = self.images()
        self.assertEqual([qword(stock, TEMPLATE_VA + 8 * i) for i in range(5)], list(TEMPLATE_HANDLERS))
        pairs, report = align_dispatcher(stock, sp)
        for index, handler in enumerate(handlers):
            self.assertEqual(handler['verdict'], 'equivalent',
                             'a non-equivalent template handler needs the stop-and-report decision')
            self.assertTrue(handler['effect'].strip())
            s, p = hexint(handler['stock']), hexint(handler['sp'])
            self.assertEqual(qword(sp, TEMPLATE_SP_COPY + 8 * index), p, 'the SP ROM copy names the compacted handler')
            self.assertEqual(pairs[s], p)
            # walk both blocks to the epilogue: same words except the folded x1 chain
            folds = 0
            while True:
                ws, wp = word(stock, s), word(sp, p)
                if ws == CHAIN_FIRST:
                    self.assertTrue(is_ldr_lit(wp) and pc_target(wp, p) == SP_POOL)
                    skipped = 0
                    while skipped < 3:
                        s += 4
                        if word(stock, s) in CHAIN_REST:
                            skipped += 1
                            continue
                        p += 4
                        self.assertEqual(word(stock, s), word(sp, p), hex(s))
                    folds += 1
                    s += 4
                    p += 4
                    continue
                ts, tp = pc_target(ws, s), pc_target(wp, p)
                if branch_class(ws) is None:
                    self.assertEqual(ws, wp, hex(s))
                else:
                    self.assertEqual(branch_class(ws), branch_class(wp), hex(s))
                    self.assertEqual(pairs.get(ts, ts), tp, hex(s))
                s += 4
                p += 4
                if is_b(ws) and ts == STOCK_EPILOGUE:
                    self.assertEqual(tp, SP_EPILOGUE)
                    break
            self.assertEqual(folds, 1)
            self.assertEqual(handler['stock_words'], (s - hexint(handler['stock'])) // 4)
            self.assertEqual(handler['sp_words'], (p - hexint(handler['sp'])) // 4)

    def test_dispositions_recorded_for_both_spans(self):
        rows = self.data['dispositions']
        self.assertEqual([r['span_file_offset'] for r in rows], list(DISPOSITION_SPANS))
        by = {r['span_file_offset']: r for r in rows}
        assoc, wrapper = by['0x4d36070'], by['0x4bf4fe8']
        self.assertEqual((hexint(assoc['va']), hexint(assoc['sp_value']), hexint(assoc['stock_value'])), (0x44E96070, 0x4327A9F0, 0))
        self.assertEqual((hexint(wrapper['va']), hexint(wrapper['sp_value']), hexint(wrapper['stock_value'])),
                         (0x44D54FE8, 0x40F41520, 0x40518D90))
        for row in rows:
            self.assertEqual(row['decision'], 'drop')
            self.assertEqual(row['serves'], 'menu_layer')
            self.assertTrue(row['reason'].strip())
            self.assertNotIn('slot_offset', row, 'a dropped span ports nothing')
        stock, sp, spans = self.images()
        self.assertEqual((qword(stock, 0x44E96070), qword(sp, 0x44E96070)), (0, 0x4327A9F0))
        self.assertEqual((qword(stock, 0x44D54FE8), qword(sp, 0x44D54FE8)), (0x40518D90, 0x40F41520))
        page = [s for s in spans if int(s['file_offset'], 16) == 0x3119498][0]
        begin = int(page['va'], 16)
        self.assertTrue(begin <= 0x4327A9F0 < begin + len(page['bytes']) // 2, 'the pointer target lies in the page data span')
        # the engine gate is a leaf: it never reaches the wrapper or the association
        self.assertFalse(any(is_bl(word(sp, va)) for va in range(GATE_VA, 0x40F41204, 4)))
        # the association list names item 0x040021F6 (the effective type) once
        self.assertEqual((qword(sp, 0x4327A9F0), qword(sp, 0x4327A9E8), qword(sp, 0x4327A9F0 + 8)), (1, 0x040021F6, 0x4327A9E8))

    def test_no_family_or_peer_window_inside_extracted_ranges(self):
        self.assertTrue(CATALOGS, 'no built recipe catalog under build/*/catalog')
        windows = []
        for path in CATALOGS:
            for window in json.loads(path.read_text(encoding='utf-8'))['windows']:
                windows.append((hexint(window['address']), hexint(window['address']) + window['bytes']))
        self.assertIn((0x40F3E78C, 0x40F3E790), windows, 'framing Q3 hook missing from the catalogs')
        if PEERS.is_file():
            for name, peer in json.loads(PEERS.read_text(encoding='utf-8')).items():
                if name != 'sp_af':
                    windows += [(hexint(a), hexint(b)) for a, b in peer['spans']]
        # sp_af's own slot reservation is the slot under test, not a foreign window
        windows += [(begin, end) for begin, end, name in PEER_ARENA if name != 'sp_af']
        for segment in self.data['segments']:
            va, length = hexint(segment['va']), hexint(segment['length'])
            slot = SLOT + hexint(segment['slot_offset'])
            for label, begin in (('source range', va), ('slot copy', slot)):
                inside = [(hex(a), hex(b)) for a, b in windows if a < begin + length and begin < b]
                self.assertEqual(inside, [], f'{segment["name"]} {label} contains a family or peer window')

    def test_dropped_suffix_inventory_matches_the_bytes(self):
        stock, sp, spans = self.images()
        covered = [(hexint(d['va_begin']), hexint(d['va_end'])) for d in self.data['dropped']]
        self.assertEqual((covered[0], covered[-1]), ((0x40F41028, 0x40F41100), (0x40F4164C, REGION_END)))
        cursor = 0x40F41028
        for begin, end in covered:
            self.assertEqual(begin, cursor)
            self.assertLess(begin, end)
            cursor = end
        self.assertEqual(cursor, REGION_END)
        for item in self.data['dropped']:
            self.assertIn(item['decision'], ('drop', 'extract'))
            self.assertEqual(item['decision'] == 'extract', hexint(item['va_begin']) == GATE_VA)
        for begin, end in ((0x40F41030, 0x40F41100), (0x40F4164C, REGION_END)):
            self.assertTrue(all(word(sp, va) == 0xD503201F for va in range(begin, end, 4)), 'NOP padding expected')

    def test_arena_segments_reference_no_span_code(self):
        if not VENDOR.is_dir():
            self.skipTest('vendor snapshot missing')
        arena = (VENDOR / 'arena_v35.bin').read_bytes()
        self.assertEqual(hashlib.sha256(arena).hexdigest()[:8], '68f01f1c')
        begin = 0x401E4000
        hits = []
        for name, a, b in (('shim', 0, 924), ('z9', 0x500, 0x500 + 6224), ('dualbox', 0x1D50, 0x1D50 + 96)):
            for off in range(a, b, 4):
                w = int.from_bytes(arena[off:off + 4], 'little')
                target = pc_target(w, begin + off)
                if target is not None and REGION_BEGIN <= target < REGION_END:
                    hits.append((name, hex(begin + off)))
                sf, opc, hw, imm, rd = mov_imm(w)
                if opc == 3 and sf == 1 and hw == 1 and imm in (0x40F3, 0x40F4):
                    hits.append((name, hex(begin + off), 'movk'))
        self.assertEqual(hits, [])
        self.assertEqual(self.data['arena_reachability']['references_into_span'], 0)
        self.assertEqual(self.data['arena_reachability']['segments'], ['shim+0x0', 'z9+0x500', 'dualbox+0x1d50'])

    def test_data_files_carry_no_span_bytes(self):
        if not VENDOR.is_dir():
            self.skipTest('vendor snapshot missing')
        spans = json.loads((VENDOR / 'af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
        blob = b''.join(bytes.fromhex(s['bytes']) for s in spans).hex()
        arena = (VENDOR / 'arena_v35.bin').read_bytes().hex()
        for path in (EXTRACTED, SLOTMAP):
            data = json.loads(path.read_text(encoding='utf-8'))
            for where, value in leaves(data):
                if not isinstance(value, str) or where.endswith('sha256'):
                    continue  # digests are hashes of files, not carried bytes
                # a 0x prefix marks a number, not bytes; drop it so both checks see the digits
                digits = re.sub(r'^0[xX]', '', value)
                if re.fullmatch(r'[0-9a-fA-F]+', digits) and len(digits) % 2 == 0:
                    self.assertLessEqual(len(digits) // 2, 8, f'{path.name}{where} carries more than 8 bytes')
                if len(digits) >= 16:
                    self.assertNotIn(digits.lower(), blob, f'{path.name}{where} copies span bytes')
                    self.assertNotIn(digits.lower(), arena, f'{path.name}{where} copies arena bytes')

    def test_document_carries_the_decomposition_evidence(self):
        self.assertTrue(DOC.is_file(), f'{DOC.relative_to(ROOT)} is missing')
        text = DOC.read_text(encoding='utf-8')
        self.assertRegex(text, r'(?m)^## 分解', 'the decomposition section heading is missing')
        body = text[text.index('## 分解'):]
        for token in ('0x40F41100', '0x40F41208', '0x0A03D49D04', '0x40F3AA74', '0x4327A9C0', '0xA02A60668',
                      '0x40F3A8D0', '0x44ECB668', '0x4D36070', '0x4BF4FE8', '0x40F3E78C', '0x40ED3B90',
                      '0x40F43420', '0x409B2000', '0x7100341F', '0x40ED3C4C', '0x43900F20', '0x40F3C684',
                      '0x40F41520', '0x40518D90', '0x4327A9F0', '0x9BDB95000'):
            self.assertIn(token, body, token)
        headings = {line.lstrip('#').strip() for line in text.splitlines() if line.startswith('#')}
        # every evidence pointer anywhere in the data file names an existing heading of the document
        checked = 0
        for node in nodes(self.data):
            evidence = node.get('evidence') if isinstance(node, dict) else None
            if isinstance(evidence, dict):
                self.assertEqual(evidence['doc'], 'docs/plugins/sp_af-addresses.md')
                self.assertIn(evidence['section'], headings, f'section heading missing: {evidence["section"]}')
                checked += 1
        self.assertGreaterEqual(checked, 12)
        slotmap = json.loads(SLOTMAP.read_text(encoding='utf-8'))
        self.assertIn(slotmap['evidence']['section'], headings)


class SpAfSlotmap(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SLOTMAP.is_file(), f'{SLOTMAP.relative_to(ROOT)} is missing')
        self.data = json.loads(SLOTMAP.read_text(encoding='utf-8'))
        self.regions = [(r['name'], hexint(r['offset']), hexint(r['offset']) + r['size']) for r in self.data['regions']]
        self.by_name = {r['name']: r for r in self.data['regions']}

    def test_schema_and_bounds(self):
        self.assertEqual(self.data['schema'], SLOTMAP_SCHEMA)
        self.assertEqual((hexint(self.data['slot']), self.data['size'], hexint(self.data['limit'])),
                         (SLOT, SLOT_SIZE, SLOT + SLOT_SIZE))
        self.assertEqual(len(self.by_name), len(self.data['regions']))
        for name, begin, end in self.regions:
            self.assertLess(begin, end, name)
            self.assertLessEqual(end, SLOT_SIZE, name)
            self.assertEqual(begin % 4, 0, name)

    def test_regions_are_exclusive_and_within_64k(self):
        ordered = sorted(self.regions, key=lambda r: r[1])
        for (n1, b1, e1), (n2, b2, e2) in zip(ordered, ordered[1:]):
            self.assertLessEqual(e1, b2, f'{n1} overlaps {n2}')
        self.assertLessEqual(sum(e - b for _, b, e in ordered), SLOT_SIZE)
        free = [(hexint(a), hexint(b)) for a, b in self.data['free']]
        for _, begin, end in ordered:
            self.assertFalse(any(a < end and begin < b for a, b in free), f'region {begin:#x} overlaps a free interval')
        # regions and free intervals tile the whole slot without gaps
        cursor = 0
        for begin, end in sorted([(b, e) for _, b, e in ordered] + free):
            self.assertEqual(begin, cursor, 'regions and free intervals must tile the slot')
            cursor = end
        self.assertEqual(cursor, SLOT_SIZE)

    def test_entry_and_handler_cover_the_former_toggle_stub_area(self):
        # synced to the entry-plus-handler layout of sp-af-arena.json (Ruling T5-2): the entry
        # reserves 0x3E0..0x4A0, the handler sits at 0x4A0..0x4C8, and covers records that the
        # whole 0x3E0..0x500 span replaces the SP toggle stub area
        entry, handler = self.by_name['component_entry'], self.by_name['write_handler']
        self.assertEqual((hexint(entry['offset']), entry['size']), (0x3E0, 192))
        self.assertEqual((hexint(handler['offset']), handler['size']), (0x4A0, 40))
        self.assertEqual([hexint(x) for x in handler['covers']], [0x3E0, 0x500])
        self.assertEqual(hexint(entry['offset']) + entry['size'], 0x4A0)
        self.assertEqual(hexint(handler['offset']) + handler['size'], 0x4C8)
        rules = self.data['rules']
        self.assertEqual((hexint(rules['component_entry_offset']), rules['component_entry_reserved'],
                          hexint(rules['write_handler_entry']), rules['write_handler_size']),
                         (0x3E0, 192, 0x4A0, 40))
        self.assertEqual([r['name'] for r in self.data['regions'] if r.get('source', '').startswith('arena')],
                         ['shim', 'z9_slice', 'dualbox_stub'])
        for name, offset, size in (('shim', 0, 924), ('z9_slice', 0x500, 6224), ('dualbox_stub', 0x1D50, 96)):
            region = self.by_name[name]
            self.assertEqual((hexint(region['offset']), region['size']), (offset, size), name)
            self.assertEqual(region['owner'], 'task5', name)

    def test_extracted_code_starts_at_0x2000_aligned_with_literal_on_the_same_page(self):
        code = self.by_name['extracted_code']
        self.assertEqual((hexint(code['offset']), code['align'], code['owner']), (0x2000, 4, 'task6'))
        pages = {hexint(p['page']): p['flag'] for p in self.data['pages']}
        self.assertEqual(len(pages), len(self.data['pages']))
        for literal in self.data['literal_pools']:
            page, consumer = hexint(literal['page']) & ~0xFFF, hexint(literal['consumer_page']) & ~0xFFF
            self.assertEqual(pages[page], literal['flag'])
            self.assertEqual(pages[consumer], pages[page], 'literal pool and consumer code must share one flag')
            pool = self.by_name[literal['region']]
            self.assertEqual((hexint(pool['offset']), pool['size'], pool['flag']),
                             (hexint(literal['offset']), 8, literal['flag']))
            self.assertEqual(SLOT + hexint(pool['offset']) & ~0xFFF, page)
        for name, begin, end in self.regions:
            self.assertIn((SLOT + begin) & ~0xFFF, pages, f'{name} page has no flag')
            self.assertEqual(pages[(SLOT + begin) & ~0xFFF], self.by_name[name]['flag'], name)

    def test_slotmap_agrees_with_the_extracted_data(self):
        extracted = json.loads(EXTRACTED.read_text(encoding='utf-8'))
        code = self.by_name['extracted_code']
        self.assertEqual(code['items'], [s['name'] for s in extracted['segments']])
        for segment in extracted['segments']:
            offset = hexint(segment['slot_offset'])
            self.assertEqual(offset, hexint(code['offset']))
            self.assertLessEqual(offset + hexint(segment['length']), hexint(code['offset']) + code['size'])
        for literal in extracted['literals']:
            pool = [p for p in self.data['literal_pools'] if p['name'] == literal['name']]
            self.assertEqual(len(pool), 1)
            self.assertEqual((hexint(pool[0]['offset']), pool[0]['size'], hexint(pool[0]['value'])),
                             (hexint(literal['slot_offset']), 8, hexint(literal['value'])))
        self.assertEqual(hexint(self.data['slot']), hexint(extracted['slot']))


if __name__ == '__main__':
    unittest.main()
