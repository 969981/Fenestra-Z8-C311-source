"""Pin the arena relocation, the external-branch re-encoding and the two sp_af native routines."""
from collections import Counter
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))

from z8_wlm_v051_validation import FOUNDATION_SHA
from z8_native_capsule import branch_word
from z8_native_profile import BASE, STOCK_SHA256

ARENA = ROOT / 'host' / 'data' / 'sp-af-arena.json'
SLOTMAP = ROOT / 'host' / 'data' / 'sp-af-slotmap.json'
PATCHES = ROOT / 'host' / 'data' / 'sp-af-patches.json'
DOC = ROOT / 'docs' / 'plugins' / 'sp_af-addresses.md'
VENDOR = ROOT / 'vendor' / 'SP-z8-spd-v36lite'
BLOB = VENDOR / 'data' / 'arena_v35.bin'
PROVENANCE = VENDOR / 'FENESTRA-PROVENANCE.json'
LOCK = ROOT / 'vendor' / 'SP-z8-spd-v36lite.lock.json'
STOCK = ROOT / 'inputs' / 'z8-c311-main.bin'
FOUNDATION = ROOT / 'inputs' / 'cold-retry3-main.bin'
NATIVE = ROOT / 'nativepacks' / 'sp_af'
ENTRY_S = NATIVE / 'component_entry.S'
HANDLER_S = NATIVE / 'write_handler.S'
LD = NATIVE / 'sp_af.ld'
TOOLS = ROOT.parent.parent / 'tools'
LLVM = TOOLS / 'LLVM-19.1.5-Linux-X64' / 'bin'
LD_LIBS = TOOLS / 'llvm-libs' / 'usr' / 'lib' / 'x86_64-linux-gnu'

SCHEMA = 'fenestra.sp-af-arena/v1'
SLOT = 0x409B0000
SLOT_SIZE = 0x10000
# SP loads the arena at 0x401E4000 (entry_S1_producer sp_target); the route moves it to the slot as a unit
ORIG = 0x401E4000
ARENA_SHA256 = '68f01f1cb9df467ce8a9a8d3dc25545c4d7c3fd85529c8fcf5ffb1fa07b0b86f'
ARENA_BYTES = 7600
SEGMENTS = (('shim', 0x0, 924), ('z9_slice', 0x500, 6224), ('dualbox_stub', 0x1D50, 96))   # (name, offset, size)
NOP = 0xD503201F
# the area that replaces the dropped SP toggle stub (0x3E0..0x454) and its NOP fill (0x454..0x500)
AREA_BEGIN, AREA_END = 0x3E0, 0x500
STUB_END = 0x454
SHIM_FILL = (0x39C, 0x3E0)
STUB_FILL = (0x454, 0x500)
# the component entry (init routine) and the write handler inside the area
INIT_OFFSET, INIT_RESERVED, INIT_SIZE = 0x3E0, 0xC0, 176
EVENT_AT, PENDING_AT, CONTEXT_AT = 0x8C, 0xA4, 0xAC
HANDLER_OFFSET, HANDLER_SIZE = 0x4A0, 40
MASK_BASE = 0x0A03D49D04
MARKER = 0x3146415A
PHOTO_ADDR, PHOTO_DEFAULT, PHOTO_BITS = 0x0A03D49D08, 0x5F0, 0x5FF
VIDEO_ADDR, VIDEO_DEFAULT, VIDEO_BITS = 0x0A03D49D0C, 0x6F0, 0x6F1
SHIM_EXIT = 0x40E236B0
DUALBOX_RETURN = 0x403852C8
PRODUCER_ENTRY_VA, DUALBOX_ENTRY_VA = 0x40DFF688, 0x403852C4
# the 30 Z9 calls: factory function -> count
Z9_TARGETS = {0x40DB7650: 1, 0x40E116E8: 4, 0x40DFE878: 6, 0x40DFEA00: 1, 0x40E03DB0: 1, 0x40DFE988: 8,
              0x40E24E18: 1, 0x40DFE898: 2, 0x40E03740: 5, 0x40E038E8: 1}
EXTERNAL = 35
INTERNAL = 430
CROSS_SEGMENT = ((0x260, 'bl', 0x500),)
REGION_BEGIN, REGION_END = 0x40F3911C, 0x40F433EC
CODE_BEGIN, CODE_END = 0x40170000, 0x41290000
# FxNativePackEntry ABI from include/fenestra_native_pack.h (sizes pinned by the aarch64 static asserts)
HOST_BYTES, EXPORTS_BYTES, PACK_ABI = 40, 56, 1
FX_OK, FX_ARGUMENT = 0, 1
EVENTS = (1, 2, 3, 4, 5, 6)


def hexint(text):
    return int(text, 16) if isinstance(text, str) else text


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


# --- pure decoders; capstone and llvm-objdump cross-check them ---
def is_b(w):       return (w & 0xFC000000) == 0x14000000
def is_bl(w):      return (w & 0xFC000000) == 0x94000000
def is_bcond(w):   return (w & 0xFF000010) == 0x54000000
def is_cbz(w):     return (w & 0x7E000000) in (0x34000000, 0x35000000)
def is_tbz(w):     return (w & 0x7E000000) in (0x36000000, 0x37000000)
def is_adr(w):     return (w & 0x1F000000) == 0x10000000
def is_adrp(w):    return (w & 0x1F000000) == 0x90000000
def is_ldr_lit(w): return (w & 0x3B000000) == 0x18000000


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


def kind_of(w):
    for kind, test in (('b', is_b), ('bl', is_bl), ('bcond', is_bcond), ('cbz', is_cbz), ('tbz', is_tbz),
                       ('adr', is_adr), ('adrp', is_adrp), ('ldr_lit', is_ldr_lit)):
        if test(w):
            return kind
    return None


def word(blob, off):
    return int.from_bytes(blob[off:off + 4], 'little')


def put_word(blob, off, value):
    blob[off:off + 4] = value.to_bytes(4, 'little')


def in_segments(off):
    return any(a <= off < a + size for _, a, size in SEGMENTS)


def pc_relative(blob, base):
    """Every PC-relative instruction of the three segments as (segment, offset, kind, word, target offset)."""
    out = []
    for name, a, size in SEGMENTS:
        for off in range(a, a + size, 4):
            w = word(blob, off)
            target = pc_target(w, base + off)
            if target is not None:
                out.append((name, off, kind_of(w), w, target - base))
    return out


def split_branches(blob, base):
    """(external, internal): targets outside the three segments vs. inside them."""
    external, internal = [], []
    for name, off, kind, w, target in pc_relative(blob, base):
        (internal if in_segments(target) else external).append((name, off, kind, w, target + base))
    return external, internal


def leaves(node, path=''):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from leaves(value, path + '/' + key)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from leaves(value, path + '[' + str(i) + ']')
    else:
        yield path, node


def nodes(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from nodes(value)
    elif isinstance(node, list):
        for value in node:
            yield from nodes(value)


def capstone():
    if importlib.util.find_spec('capstone') is None:
        return None
    import capstone
    return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)


def disassemble(md, blob, base, begin, end):
    """(mnemonic, operands) for every word of [begin, end); an undecodable word fails."""
    out = []
    for off in range(begin, end, 4):
        decoded = list(md.disasm(bytes(blob[off:off + 4]), base + off))
        if len(decoded) != 1 or decoded[0].size != 4:
            raise AssertionError(f'undecodable word at +{off:#x}: {word(blob, off):08x}')
        out.append((decoded[0].mnemonic, decoded[0].op_str))
    return out


def run_tool(name, args, timeout=60):
    env = dict(os.environ)
    if LD_LIBS.is_dir():  # ld.lld 19.1.5 of the official package needs the libxml2 shim
        env['LD_LIBRARY_PATH'] = str(LD_LIBS) + (':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    return subprocess.run([str(LLVM / name), *map(str, args)], capture_output=True, text=True, timeout=timeout,
                          env=env, check=True).stdout


def assemble(folder):
    """Assemble and link the two routines at their slot addresses: (init bytes, handler bytes, elf bytes)."""
    entry_o, handler_o, elf = folder / 'component_entry.o', folder / 'write_handler.o', folder / 'sp_af_entry.elf'
    for source, obj in ((ENTRY_S, entry_o), (HANDLER_S, handler_o)):
        run_tool('clang', ['--target=aarch64-none-elf', '-c', source, '-o', obj])
    run_tool('ld.lld', ['-m', 'aarch64elf', '--no-dynamic-linker', '-T', LD, entry_o, handler_o, '-o', elf])
    parts = []
    for section in ('.text.sp_af_init', '.text.sp_af_write_handler'):
        out = folder / (section.strip('.') + '.bin')
        run_tool('llvm-objcopy', ['-O', 'binary', '--only-section=' + section, elf, out])
        parts.append(out.read_bytes())
    return parts[0], parts[1], elf.read_bytes()


def relocate(arena, data, area=None):
    """The relocated blob: arena plus the re-encoding list, [0x3E0, 0x500) replaced by area when given."""
    blob = bytearray(arena)
    for entry in data['branches']['reencode']:
        off = hexint(entry['offset'])
        if word(blob, off) != int(entry['old_word'], 16):  # the words are recorded as u32 values, the blob is little-endian
            raise AssertionError(f'preimage differs at +{off:#x}')
        put_word(blob, off, int(entry['new_word'], 16))
    if area is not None:
        blob[AREA_BEGIN:AREA_END] = area
    return bytes(blob)


def build_area(init, handler):
    """The 288-byte area: init unit, NOP pad to the handler offset, handler, NOP pad to 0x500."""
    nop = NOP.to_bytes(4, 'little')
    return (init + nop * ((HANDLER_OFFSET - AREA_BEGIN - len(init)) // 4)
            + handler + nop * ((AREA_END - HANDLER_OFFSET - len(handler)) // 4))


# golden encodings of the two original routines (this project's own code, not SP bytes)
# The seed block (+0x40..+0x54) stores the photo mask, the video mask, then the marker (Ruling U-4): the
# marker is the commit point, so w11 keeps the marker value from the compare to the last store and the two
# defaults travel in w12. The compare and its skip branch are byte-identical to the marker-first layout.
INIT_HEX = (
    '200400b4010400b4090040b90b0440b90a0580523f05007160014a7a43030054'
    '89a093d2897aa0f24901c0f22a0140b94b2b8852cb28a6725f010b6bc0000054'
    '0cbe80522c0500b90cde80522c0900b92b0100b9090780522a0080522a240029'
    '3f7c01293f7c01a9ea0100100b010010ec0100102ba802a92c1000f900008052'
    'c0035fd620008052c0035fd6290400513f15007120008052090080522091801a'
    'c0035fd600008052c0035fd600000000'
)

HANDLER_HEX = (
    'e9bf80522ade80520000090a21000a0a0ba193d28b7aa0f24b01c0f2600100b9'
    '610500b9c0035fd6')

INIT_MNEMONICS = ['cbz', 'cbz', 'ldr', 'ldr', 'mov', 'cmp', 'ccmp', 'b.lo', 'mov', 'movk', 'movk', 'ldr', 'mov', 'movk',
                  'cmp', 'b.eq', 'mov', 'str', 'mov', 'str', 'str', 'mov', 'mov', 'stp', 'stp', 'stp', 'adr', 'adr',
                  'adr', 'stp', 'str', 'mov', 'ret', 'mov', 'ret', 'sub', 'cmp', 'mov', 'mov', 'csel', 'ret', 'mov', 'ret']
HANDLER_MNEMONICS = ['mov', 'mov', 'and', 'and', 'mov', 'movk', 'movk', 'str', 'str', 'ret']
# both decoders print MOVZ as "mov"; these are every MOV/MOVK/AND/STR/STP/LDR operand string of the two units
INIT_MOV = ['w10, #0x28', 'x9, #0x9d04', 'w11, #0x415a', 'w12, #0x5f0', 'w12, #0x6f0', 'w9, #0x38', 'w10, #1', 'w0, #0',
            'w0, #1', 'w0, #1', 'w9, #0', 'w0, #0']
INIT_MOVK = ['x9, #0x3d4, lsl #16', 'x9, #0xa, lsl #32', 'w11, #0x3146, lsl #16']
# the record stores in program order: photo mask, video mask, marker last (the commit point), then the exports
INIT_STR = ['w12, [x9, #4]', 'w12, [x9, #8]', 'w11, [x9]', 'x12, [x1, #0x20]']
INIT_SEED_WRITES = [(PHOTO_ADDR, 4, PHOTO_DEFAULT), (VIDEO_ADDR, 4, VIDEO_DEFAULT), (MASK_BASE, 4, MARKER)]
INIT_STP = ['w10, w9, [x1]', 'wzr, wzr, [x1, #8]', 'xzr, xzr, [x1, #0x10]', 'x11, x10, [x1, #0x28]']
INIT_LDR = ['w9, [x0]', 'w11, [x0, #4]', 'w10, [x9]']
HANDLER_MOV = ['w9, #0x5ff', 'w10, #0x6f1', 'x11, #0x9d08']
HANDLER_MOVK = ['x11, #0x3d4, lsl #16', 'x11, #0xa, lsl #32']
HANDLER_AND = ['w0, w0, w9', 'w1, w1, w10']
HANDLER_STR = ['w0, [x11]', 'w1, [x11, #4]']


class SpAfArenaData(unittest.TestCase):
    def setUp(self):
        self.assertTrue(ARENA.is_file(), f'{ARENA.relative_to(ROOT)} is missing')
        self.data = json.loads(ARENA.read_text(encoding='utf-8'))
        self.slotmap = json.loads(SLOTMAP.read_text(encoding='utf-8'))

    def arena(self):
        if not (BLOB.is_file() and VENDOR.is_dir()):
            self.skipTest('vendor snapshot missing (local inputs)')
        arena = BLOB.read_bytes()
        self.assertEqual((len(arena), hashlib.sha256(arena).hexdigest()), (ARENA_BYTES, ARENA_SHA256))
        return arena

    def test_schema_sources_and_slot(self):
        self.assertEqual(self.data['schema'], SCHEMA)
        self.assertEqual(hexint(self.data['slot']), SLOT)
        self.assertEqual(self.data['slot'], self.slotmap['slot'])
        source = self.data['source']
        self.assertEqual(source['file'], 'data/arena_v35.bin')
        self.assertEqual(source['vendor'], 'vendor/SP-z8-spd-v36lite')
        self.assertEqual((source['bytes'], source['sha256']), (ARENA_BYTES, ARENA_SHA256))
        self.assertEqual(hexint(source['sp_load_address']), ORIG)
        for path in (PROVENANCE, LOCK):
            if path.is_file():
                lock = json.loads(path.read_text(encoding='utf-8'))
                files = lock['files'] if 'files' in lock else lock
                self.assertEqual(files['data/arena_v35.bin']['sha256'], ARENA_SHA256, path.name)

    def test_segments_match_the_slotmap_and_the_arena_runs(self):
        arena = self.arena()
        segments = self.data['segments']
        self.assertEqual([(s['name'], hexint(s['offset']), s['size']) for s in segments], list(SEGMENTS))
        by_name = {r['name']: r for r in self.slotmap['regions']}
        for segment in segments:
            region = by_name[segment['name']]
            self.assertEqual((hexint(region['offset']), region['size']), (hexint(segment['offset']), segment['size']))
            self.assertEqual(region['source'], f'arena_v35.bin+{segment["offset"]}')
            self.assertEqual(hexint(segment['slot_offset']), hexint(segment['offset']), 'the relative layout is unchanged')
            self.assertEqual(region['owner'], 'task5')
        # the arena's own layout: code runs separated by NOP fill, ending exactly at 0x1DB0
        runs = []
        for off in range(0, len(arena), 4):
            kind = 'nop' if word(arena, off) == NOP else 'code'
            if runs and runs[-1][2] == kind:
                runs[-1][1] = off + 4
            else:
                runs.append([off, off + 4, kind])
        self.assertEqual((runs[0][:2], runs[-1][:2], len(arena)), ([0, 0x12C], [0x1A98, 0x1DB0], 0x1DB0))
        self.assertEqual(len(runs), 25)
        for begin, end in (SHIM_FILL, STUB_FILL):
            self.assertIn([begin, end, 'nop'], runs, f'NOP fill {begin:#x}..{end:#x}')
        stub = [r for r in runs if r[0] == AREA_BEGIN]
        self.assertEqual(stub, [[AREA_BEGIN, STUB_END, 'code']], 'the toggle stub is code from 0x3E0 to 0x454')

    def test_toggle_stub_boundaries_are_recorded(self):
        arena = self.arena()
        stub = self.data['dropped']['toggle_stub']
        self.assertEqual((hexint(stub['offset']), hexint(stub['end']), stub['bytes'], stub['decision']),
                         (AREA_BEGIN, STUB_END, 116, 'drop'))
        self.assertEqual(stub['first_word'], format(word(arena, AREA_BEGIN), '08x'))
        self.assertEqual(stub['last_word'], format(word(arena, STUB_END - 4), '08x'))
        self.assertEqual(word(arena, AREA_BEGIN), 0xB8745AC9)       # ldr w9, [x22, w20, uxtw #2]
        self.assertEqual(word(arena, STUB_END - 8), 0xF2A81E9E)     # movk x30, #0x40f4, lsl #16
        self.assertEqual(pc_target(word(arena, STUB_END - 4), ORIG + STUB_END - 4), 0x40F414F0)
        # the stub materializes the photo mask address 0xA03D49D08 before its final exit
        self.assertEqual([word(arena, 0x3F8 + 4 * i) for i in range(3)], [0xD293A109, 0xF2A07A89, 0xF2C00149])
        fill = self.data['dropped']['fill']
        self.assertEqual([(hexint(f['begin']), hexint(f['end']), f['word'], f['action']) for f in fill],
                         [(SHIM_FILL[0], SHIM_FILL[1], 'd503201f', 'keep'), (STUB_FILL[0], STUB_FILL[1], 'd503201f', 'replace')])
        self.assertTrue(stub['note'].strip())

    def test_every_branch_decodes_and_the_external_list_is_complete(self):
        arena = self.arena()
        external, internal = split_branches(arena, ORIG)
        self.assertEqual((len(external), len(internal)), (EXTERNAL, INTERNAL))
        self.assertEqual((self.data['branches']['count'], self.data['branches']['internal_count']), (EXTERNAL, INTERNAL))
        listed = self.data['branches']['reencode']
        self.assertEqual(len(listed), EXTERNAL)
        self.assertEqual([(e['segment'], hexint(e['offset']), e['kind'], hexint(e['target'])) for e in listed],
                         [(n, o, kind_of(w), t) for n, o, _, w, t in external])
        self.assertEqual(len({hexint(e['offset']) for e in listed}), EXTERNAL)
        # the three segments hold no ADRP, ADR or LDR (literal): nothing else depends on the load address
        self.assertEqual({k for _, _, k, _, _ in pc_relative(arena, ORIG)}, {'b', 'bl', 'bcond', 'cbz', 'tbz'})
        # one branch leaves its own segment but stays inside the blob: the shim calls the Z9 slice entry
        cross = [(o, k, t - ORIG) for n, o, k, _, t in internal
                 if not any(a <= t - ORIG < a + size for name, a, size in SEGMENTS if name == n)]
        self.assertEqual(cross, [c for c in CROSS_SEGMENT])
        recorded = self.data['branches']['cross_segment']
        self.assertEqual(len(recorded), 1)
        self.assertEqual((hexint(recorded[0]['at']), recorded[0]['kind'], recorded[0]['action']), (0x260, 'bl', 'keep'))
        self.assertEqual(hexint(recorded[0]['target']), ORIG + 0x500)
        self.assertEqual(hexint(recorded[0]['slot_target']), SLOT + 0x500)
        self.assertTrue(recorded[0]['note'].strip())
        self.assertTrue(self.data['branches']['rule'].strip())

    def test_reencoded_words_preserve_every_target(self):
        arena = self.arena()
        external, _ = split_branches(arena, ORIG)
        self.assertEqual(sorted(t for n, _, _, _, t in external if n == 'shim'), [SHIM_EXIT] * 4)
        self.assertEqual(sorted(t for n, _, _, _, t in external if n == 'dualbox_stub'), [DUALBOX_RETURN])
        counts = {}
        for n, _, k, _, t in external:
            if n == 'z9_slice':
                self.assertEqual(k, 'bl')
                counts[t] = counts.get(t, 0) + 1
        self.assertEqual(counts, Z9_TARGETS)
        for entry in self.data['branches']['reencode']:
            off = hexint(entry['offset'])
            old, new = (int(entry[k], 16) for k in ('old_word', 'new_word'))  # recorded as u32 values
            self.assertEqual(entry['old_word'], format(word(arena, off), '08x'), f'old word at +{off:#x}')
            self.assertEqual(pc_target(old, ORIG + off), hexint(entry['target']), f'old word target at +{off:#x}')
            self.assertEqual(hexint(entry['sp_target']), hexint(entry['target']))
            linked = entry['kind'] == 'bl'
            self.assertEqual(is_bl(old), linked)
            self.assertEqual(new, int.from_bytes(branch_word(SLOT + off, hexint(entry['target']), linked=linked), 'little'),
                             f're-encoding at +{off:#x}')
            self.assertEqual(pc_target(new, SLOT + off), hexint(entry['target']), f'new word target at +{off:#x}')
            self.assertEqual(kind_of(new), entry['kind'])
            self.assertNotEqual(new, old)
            self.assertEqual(new & 0xFC000000, old & 0xFC000000, 'only the immediate changes')
            # the whole blob moves by 0x7CC000 bytes, so every external imm26 shifts by exactly -0x1F3000 words
            self.assertEqual(((new - old) & 0x3FFFFFF), (0x4000000 - 0x1F3000), f'uniform shift at +{off:#x}')
        self.assertEqual(sorted(hexint(e['offset']) for e in self.data['branches']['reencode']), sorted(o for _, o, _, _, _ in external))

    def test_relocated_segments_decode_to_the_same_absolute_targets(self):
        arena = self.arena()
        blob = relocate(arena, self.data)
        self.assertEqual(len(blob), len(arena))
        changed = {hexint(e['offset']) for e in self.data['branches']['reencode']}
        self.assertEqual([o for o in range(0, len(arena), 4) if blob[o:o + 4] != arena[o:o + 4]], sorted(changed))
        old_external, old_internal = split_branches(arena, ORIG)
        new_external, new_internal = split_branches(blob, SLOT)
        # external: same sites, same absolute targets; internal: same sites, target moved by the slot delta
        self.assertEqual([(n, o, k, t) for n, o, k, _, t in new_external], [(n, o, k, t) for n, o, k, _, t in old_external])
        self.assertEqual([(n, o, k, t - SLOT) for n, o, k, _, t in new_internal], [(n, o, k, t - ORIG) for n, o, k, _, t in old_internal])
        for _, o, _, w, _ in old_internal:
            self.assertEqual(word(blob, o), w, f'internal branch re-encoded at +{o:#x}')
        md = capstone()
        if md is not None:  # no illegal encoding anywhere in the three segments, decoded at the slot address
            for name, a, size in SEGMENTS:
                disassemble(md, blob, SLOT, a, a + size)

    def test_external_targets_are_stock_code_tied_to_the_entry_patches(self):
        if not (STOCK.is_file() and FOUNDATION.is_file()):
            self.skipTest('stock or foundation image missing (local inputs)')
        stock, foundation = STOCK.read_bytes(), FOUNDATION.read_bytes()
        self.assertEqual(hashlib.sha256(stock).hexdigest(), STOCK_SHA256)
        self.assertEqual(hashlib.sha256(foundation).hexdigest(), FOUNDATION_SHA)
        patches = {p['name']: p for p in json.loads(PATCHES.read_text(encoding='utf-8'))['patches']}
        producer, dualbox = patches['entry_S1_producer'], patches['entry_S2_dualbox_E']
        self.assertEqual((hexint(producer['va']), hexint(dualbox['va'])), (PRODUCER_ENTRY_VA, DUALBOX_ENTRY_VA))
        # the producer entry patch sends the stock bl at 0x40DFF688 into the shim at the SP arena: that fixes ORIG
        self.assertEqual(hexint(producer['sp_target']), ORIG)
        self.assertEqual(pc_target(word(stock, PRODUCER_ENTRY_VA - BASE), PRODUCER_ENTRY_VA), SHIM_EXIT)
        # the dualbox stub re-does the patched cmp and jumps back to the next stock instruction
        self.assertEqual(word(stock, DUALBOX_ENTRY_VA - BASE), 0x71004D1F)   # cmp w8, #0x13
        self.assertEqual(DUALBOX_RETURN, DUALBOX_ENTRY_VA + 4)
        external, internal = split_branches(self.arena(), ORIG)
        targets = {t for _, _, _, _, t in external}
        self.assertEqual(targets, set(Z9_TARGETS) | {SHIM_EXIT, DUALBOX_RETURN})
        for target in targets:
            self.assertEqual(target & 3, 0)
            self.assertTrue(CODE_BEGIN <= target < CODE_END, hex(target))
            self.assertFalse(REGION_BEGIN <= target < REGION_END or SLOT <= target < SLOT + SLOT_SIZE, hex(target))
            # the callee code is identical in stock and in the foundation the capsule applies to
            self.assertEqual(stock[target - BASE:target - BASE + 16], foundation[target - BASE:target - BASE + 16], hex(target))
        self.assertEqual(foundation[SLOT - BASE:SLOT - BASE + SLOT_SIZE], bytes(SLOT_SIZE))
        # exactly one BL leaves its own segment (the shim calling the Z9 slice entry); the Z9 slice and the dualbox
        # stub hold no BL that stays inside the blob at all
        cross_bl = [(n, o, k, t) for n, o, k, _, t in internal if k == 'bl'
                    and not any(a <= t - ORIG < a + size for name, a, size in SEGMENTS if name == n)]
        self.assertEqual(cross_bl, [('shim', 0x260, 'bl', ORIG + 0x500)])
        self.assertEqual(Counter(n for n, _, k, _, _ in internal if k == 'bl'), {'shim': 21, 'z9_slice': 15})


class SpAfRoutines(unittest.TestCase):
    def setUp(self):
        self.assertTrue(ARENA.is_file(), f'{ARENA.relative_to(ROOT)} is missing')
        self.data = json.loads(ARENA.read_text(encoding='utf-8'))
        if not LLVM.is_dir():
            self.skipTest('pinned LLVM 19.1.5 toolchain missing (../../tools/LLVM-19.1.5-Linux-X64)')
        for path in (ENTRY_S, HANDLER_S, LD):
            self.assertTrue(path.is_file(), f'{path.relative_to(ROOT)} is missing')
        folder = tempfile.TemporaryDirectory(prefix='sp-af-entry-')
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.init, self.handler, self.elf = assemble(self.folder)

    def test_layout_constants_and_the_linker_script(self):
        init, handler = self.data['init'], self.data['write_handler']
        self.assertEqual((hexint(init['offset']), hexint(init['slot_address'])), (INIT_OFFSET, SLOT + INIT_OFFSET))
        self.assertEqual((init['role'], init['reserved'], init['size']), ('component_entry', INIT_RESERVED, INIT_SIZE))
        self.assertEqual((hexint(handler['offset']), hexint(handler['slot_address']), handler['size']),
                         (HANDLER_OFFSET, SLOT + HANDLER_OFFSET, HANDLER_SIZE))
        self.assertEqual((init['source'], handler['source']), ('nativepacks/sp_af/component_entry.S', 'nativepacks/sp_af/write_handler.S'))
        assembly = self.data['assembly']
        self.assertEqual((assembly['linker_script'], assembly['llvm'], assembly['target']),
                         ('nativepacks/sp_af/sp_af.ld', '../../tools/LLVM-19.1.5-Linux-X64/bin', 'aarch64-none-elf'))
        area = self.data['area']
        self.assertEqual((hexint(area['begin']), hexint(area['end']), area['fill_word']), (AREA_BEGIN, AREA_END, 'd503201f'))
        self.assertEqual(INIT_OFFSET + INIT_RESERVED, HANDLER_OFFSET)
        self.assertLessEqual(INIT_SIZE, INIT_RESERVED)
        self.assertLessEqual(HANDLER_OFFSET + HANDLER_SIZE, AREA_END)
        regions = {r['name']: r for r in json.loads(SLOTMAP.read_text(encoding='utf-8'))['regions']}
        self.assertEqual(sorted(self.data['area']['slotmap_regions']), ['component_entry', 'write_handler'])
        entry, handler = (regions[n] for n in self.data['area']['slotmap_regions'])
        self.assertEqual((hexint(entry['offset']), entry['size'], entry['owner'], entry['flag']), (INIT_OFFSET, INIT_RESERVED, 'task5', 'EXEC'))
        self.assertEqual((hexint(handler['offset']), handler['size'], handler['owner'], [hexint(x) for x in handler['covers']]),
                         (HANDLER_OFFSET, HANDLER_SIZE, 'task5', [AREA_BEGIN, AREA_END]))
        rules = json.loads(SLOTMAP.read_text(encoding='utf-8'))['rules']
        self.assertEqual((hexint(rules['component_entry_offset']), rules['component_entry_reserved'], hexint(rules['write_handler_entry'])),
                         (INIT_OFFSET, INIT_RESERVED, HANDLER_OFFSET))
        self.assertEqual(sorted((hexint(a), hexint(b)) for a, b in json.loads(SLOTMAP.read_text(encoding='utf-8'))['free'])[1],
                         (HANDLER_OFFSET + HANDLER_SIZE, AREA_END), 'the pad after the handler is a free interval')
        script = LD.read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'^\s*\. = (0x[0-9A-Fa-f]+);', script, re.M),
                         ['0x' + format(SLOT + INIT_OFFSET, 'X'), '0x' + format(SLOT + HANDLER_OFFSET, 'X')])
        self.assertIn('*(.text.sp_af_init)', script)
        self.assertIn('*(.text.sp_af_write_handler)', script)

    def test_routines_assemble_to_the_pinned_encodings(self):
        self.assertEqual((len(self.init), len(self.handler)), (INIT_SIZE, HANDLER_SIZE))
        self.assertEqual(self.init.hex(), INIT_HEX)
        self.assertEqual(self.handler.hex(), HANDLER_HEX)
        self.assertEqual(self.elf[:4], b'\x7fELF')
        self.assertEqual(struct.unpack_from('<HH', self.elf, 16), (2, 183), 'ET_EXEC AArch64')
        self.assertEqual((len(self.init) // 4, len(self.handler) // 4), (len(INIT_MNEMONICS) + 1, len(HANDLER_MNEMONICS)))  # +1: the context word
        # the handler is position-independent: no PC-relative word at all
        for off in range(0, len(self.handler), 4):
            self.assertIsNone(pc_target(word(self.handler, off), SLOT + HANDLER_OFFSET + off), f'handler word {off:#x}')
        md = capstone()
        self.assertIsNotNone(md, 'capstone is required to decode the routines')
        init_dis = disassemble(md, self.init, SLOT + INIT_OFFSET, 0, len(self.init))
        handler_dis = disassemble(md, self.handler, SLOT + HANDLER_OFFSET, 0, len(self.handler))
        self.assertEqual([m for m, _ in init_dis], INIT_MNEMONICS + ['udf'])
        self.assertEqual([m for m, _ in handler_dis], HANDLER_MNEMONICS)
        # the handler: two bit sets, two ANDs, one movz/movk chain for 0xA03D49D08, two word stores
        self.assertEqual([o for m, o in handler_dis if m == 'mov'], HANDLER_MOV)
        self.assertEqual([o for m, o in handler_dis if m == 'movk'], HANDLER_MOVK)
        self.assertEqual([o for m, o in handler_dis if m == 'and'], HANDLER_AND)
        self.assertEqual([o for m, o in handler_dis if m == 'str'], HANDLER_STR)
        self.assertNotIn('sp', ' '.join(o for _, o in handler_dis), 'the handler never touches the stack')
        # the entry: host check (40, 1, ccmp #0 eq), marker compare, the two defaults in w12 and then the
        # marker store (the commit point), the exports block, the three ADRs
        self.assertEqual([o for m, o in init_dis if m == 'mov'], INIT_MOV)
        self.assertEqual([o for m, o in init_dis if m == 'movk'], INIT_MOVK)
        self.assertEqual([o for m, o in init_dis if m == 'str'], INIT_STR)
        self.assertEqual([o for m, o in init_dis if m == 'stp'], INIT_STP)
        self.assertEqual([o for m, o in init_dis if m == 'ldr'], INIT_LDR)
        self.assertEqual([(m, o) for m, o in init_dis if m in ('cmp', 'ccmp', 'csel', 'sub', 'cbz', 'b.eq', 'b.lo')],
                         [('cbz', 'x0, #0x%x' % (SLOT + INIT_OFFSET + 0x84)), ('cbz', 'x1, #0x%x' % (SLOT + INIT_OFFSET + 0x84)),
                          ('cmp', 'w9, #1'), ('ccmp', 'w11, w10, #0, eq'), ('b.lo', '#0x%x' % (SLOT + INIT_OFFSET + 0x84)),
                          ('cmp', 'w10, w11'), ('b.eq', '#0x%x' % (SLOT + INIT_OFFSET + 0x54)), ('sub', 'w9, w1, #1'),
                          ('cmp', 'w9, #5'), ('csel', 'w0, w9, w0, ls')])
        adrs = [o for m, o in init_dis if m == 'adr']
        self.assertEqual(adrs, ['x10, #0x%x' % (SLOT + INIT_OFFSET + PENDING_AT), 'x11, #0x%x' % (SLOT + INIT_OFFSET + EVENT_AT),
                                'x12, #0x%x' % (SLOT + INIT_OFFSET + CONTEXT_AT)])
        self.assertEqual([pc_target(word(self.init, 4 * i), SLOT + INIT_OFFSET + 4 * i) - (SLOT + INIT_OFFSET)
                          for i, (m, _) in enumerate(init_dis) if m == 'adr'], [PENDING_AT, EVENT_AT, CONTEXT_AT])
        self.assertEqual(init_dis[-1], ('udf', '#0'))  # the context word: zero, and a trap if ever executed
        self.assertEqual(bytes(self.init[CONTEXT_AT:CONTEXT_AT + 4]), bytes(4))
        self.assertNotIn('sp', ' '.join(o for _, o in init_dis), 'the entry never touches the stack')
        # the entry's branches stay inside its own code
        for i, (m, o) in enumerate(init_dis):
            if m.startswith('b.'):
                target = pc_target(word(self.init, 4 * i), SLOT + INIT_OFFSET + 4 * i) - (SLOT + INIT_OFFSET)
                self.assertTrue(0 <= target < EVENT_AT, hex(target))
        # the three ADRs are the entry's only PC-relative words besides its branches
        self.assertEqual(sorted(kind_of(w) for w in struct.unpack('<%dI' % (len(self.init) // 4), self.init) if kind_of(w)),
                         ['adr', 'adr', 'adr', 'bcond', 'bcond', 'cbz', 'cbz'])

    def test_calling_convention_values_are_pinned(self):
        init, handler, conv = self.data['init'], self.data['write_handler'], self.data['calling_convention']
        self.assertEqual((hexint(init['marker_address']), hexint(init['marker'])), (MASK_BASE, MARKER))
        self.assertEqual((hexint(init['photo_address']), hexint(init['photo_default'])), (PHOTO_ADDR, PHOTO_DEFAULT))
        self.assertEqual((hexint(init['video_address']), hexint(init['video_default'])), (VIDEO_ADDR, VIDEO_DEFAULT))
        self.assertEqual((hexint(handler['mask_base']), hexint(handler['photo_bits']), hexint(handler['video_bits'])),
                         (PHOTO_ADDR, PHOTO_BITS, VIDEO_BITS))
        self.assertEqual((init['marker'], init['photo_default'], init['video_default']), ('0x3146415a', '0x5f0', '0x6f0'))
        # the recorded write order is data first and the marker last (Ruling U-4); the marker-first sentence is gone
        self.assertIn('写入顺序是照片、视频、标记', init['semantics'])
        self.assertIn('提交点', init['semantics'])
        self.assertNotIn('写入顺序是标记、照片、视频', init['semantics'])
        self.assertEqual((handler['photo_bits'], handler['video_bits']), ('0x5ff', '0x6f1'))
        exports = init['abi']['exports']
        self.assertEqual((exports['abi'], exports['bytes'], exports['provider_count'], exports['symbol_count'], exports['providers'], exports['symbols']),
                         (PACK_ABI, EXPORTS_BYTES, 0, 0, 0, 0))
        self.assertEqual((hexint(exports['context']), hexint(exports['event']), hexint(exports['pending'])),
                         (SLOT + INIT_OFFSET + CONTEXT_AT, SLOT + INIT_OFFSET + EVENT_AT, SLOT + INIT_OFFSET + PENDING_AT))
        self.assertEqual(init['abi']['type'], 'FxNativePackEntry')
        write, read = conv['write'], conv['read']
        self.assertEqual((write['path'], read['path']), ('fx_sdk_call_frame(client, api, binding, &frame)', 'TABLE 读绑定，FX_BIND_COPY 语义'))
        self.assertEqual((write['binding']['kind'], write['binding']['abi'], write['binding']['bytes'], write['binding']['flags'],
                          hexint(write['binding']['address'])), ('FX_BIND_FUNCTION (1)', 'FX_CALL_AAPCS64 (5)', 0, 0, SLOT + HANDLER_OFFSET))
        self.assertEqual((write['frame']['abi'], write['frame']['bytes'], write['frame']['flags'], write['frame']['stack_bytes']), (1, 560, 0, 0))
        self.assertEqual((read['binding']['kind'], read['binding']['abi'], read['binding']['bytes'], read['binding']['flags'],
                          hexint(read['binding']['address'])), ('FX_BIND_TABLE (2)', 'FX_CALL_BYTES (2)', 8, 'FX_BIND_READ (1)', PHOTO_ADDR))
        for block, key in ((init, 'semantics'), (init, 'registers'), (handler, 'registers'), (write, 'handler_abi'), (write, 'reply'),
                           (write, 'example'), (write, 'context'), (read, 'rule'), (conv, 'effects')):
            self.assertTrue(block[key].strip(), key)
        self.assertEqual(self.data['area']['fill_word'], 'd503201f')
        layout = self.data['area']['layout']
        self.assertEqual([(x['name'], hexint(x['offset']), hexint(x['end'])) for x in layout],
                         [('init', 0x3E0, 0x490), ('pad', 0x490, 0x4A0), ('write_handler', 0x4A0, 0x4C8), ('pad', 0x4C8, 0x500)])

    def test_llvm_objdump_agrees_on_the_routine_decoding(self):
        elf = self.folder / 'sp_af_entry.elf'
        out = run_tool('llvm-objdump', ['-d', '--triple=aarch64', '--print-imm-hex', '--no-show-raw-insn', elf])
        rows = []
        for line in out.splitlines():
            m = re.match(r'\s*([0-9a-f]+):\s+(.*)$', line)
            if not m:
                continue
            text = re.sub(r'<[^>]*>', '', m.group(2)).split('//')[0].strip()
            if '.word' in text:
                self.assertEqual((int(m.group(1), 16), text.split()[-1]), (SLOT + INIT_OFFSET + CONTEXT_AT, '0x00000000'))
                continue
            if text:
                parts = text.split(None, 1)
                rows.append((int(m.group(1), 16), parts[0], parts[1].strip() if len(parts) > 1 else ''))
        self.assertEqual([a for a, _, _ in rows], [SLOT + INIT_OFFSET + 4 * i for i in range(len(INIT_MNEMONICS))] +
                         [SLOT + HANDLER_OFFSET + 4 * i for i in range(len(HANDLER_MNEMONICS))])
        self.assertEqual([m for _, m, _ in rows], INIT_MNEMONICS + HANDLER_MNEMONICS)
        self.assertEqual([o for _, m, o in rows if m == 'adr'], ['x10, 0x%x' % (SLOT + INIT_OFFSET + PENDING_AT),
                                                                   'x11, 0x%x' % (SLOT + INIT_OFFSET + EVENT_AT),
                                                                   'x12, 0x%x' % (SLOT + INIT_OFFSET + CONTEXT_AT)])
        self.assertEqual([o for _, m, o in rows if m in ('str', 'stp', 'and', 'ccmp', 'csel')],
                         ['w11, w10, #0x0, eq', 'w12, [x9, #0x4]', 'w12, [x9, #0x8]', 'w11, [x9]', 'w10, w9, [x1]',
                          'wzr, wzr, [x1, #0x8]', 'xzr, xzr, [x1, #0x10]', 'x11, x10, [x1, #0x28]', 'x12, [x1, #0x20]',
                          'w0, w9, w0, ls', 'w0, w0, w9', 'w1, w1, w10', 'w0, [x11]', 'w1, [x11, #0x4]'])

    def unicorn(self):
        if importlib.util.find_spec('unicorn') is None:
            self.skipTest('unicorn is not installed')
        import unicorn
        from unicorn import arm64_const as regs
        uc = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        uc.mem_map(SLOT, SLOT_SIZE)
        uc.mem_map(0x0A03D40000, 0x10000)   # the mask record 0x0A03D49D04 lives in this 64 KiB block
        uc.mem_map(0x50000000, 0x1000)      # return trampoline
        uc.mem_map(0x60000000, 0x1000)      # host, exports, stack
        uc.mem_write(SLOT + INIT_OFFSET, self.init)
        uc.mem_write(SLOT + HANDLER_OFFSET, self.handler)
        return uc, regs

    def call(self, uc, regs, entry, args, sentinel=0x50000000):
        """Run one routine to completion; the AAPCS64 callee-saved state must come back untouched."""
        saved = {name: 0x1234_5678_0000_0000 | int(name[1:]) for name in ('X19', 'X20', 'X21', 'X22', 'X23', 'X24', 'X25', 'X26', 'X27', 'X28')}
        for name, value in saved.items():
            uc.reg_write(getattr(regs, 'UC_ARM64_REG_' + name), value)
        uc.reg_write(regs.UC_ARM64_REG_SP, 0x6000_0F00)
        uc.reg_write(regs.UC_ARM64_REG_X29, 0x6000_0F00)
        for i, value in enumerate(args):
            uc.reg_write(getattr(regs, 'UC_ARM64_REG_X%d' % i), value)
        uc.reg_write(regs.UC_ARM64_REG_X30, sentinel)
        uc.emu_start(entry, sentinel, count=64)
        self.assertEqual(uc.reg_read(regs.UC_ARM64_REG_PC), sentinel, 'the routine did not return')
        for name, value in saved.items():
            self.assertEqual(uc.reg_read(getattr(regs, 'UC_ARM64_REG_' + name)), value, name)
        self.assertEqual((uc.reg_read(regs.UC_ARM64_REG_SP), uc.reg_read(regs.UC_ARM64_REG_X29), uc.reg_read(regs.UC_ARM64_REG_X30)),
                         (0x6000_0F00, 0x6000_0F00, sentinel))
        self.assertEqual(bytes(uc.mem_read(0x6000_0E00, 0x100)), bytes(0x100), 'the routine wrote below the stack pointer')
        return [uc.reg_read(getattr(regs, 'UC_ARM64_REG_X%d' % i)) for i in range(2)]

    def masks(self, uc):
        return struct.unpack('<III', uc.mem_read(MASK_BASE, 12))

    def test_init_seeds_once_and_is_a_valid_pack_entry(self):
        uc, regs = self.unicorn()
        HOST, EXPORTS = 0x60000000, 0x60000100
        entry = SLOT + INIT_OFFSET
        event, pending, context = (SLOT + INIT_OFFSET + d for d in (EVENT_AT, PENDING_AT, CONTEXT_AT))
        self.assertEqual((event, pending, context), (SLOT + 0x46C, SLOT + 0x484, SLOT + 0x48C))
        def host(abi=PACK_ABI, size=HOST_BYTES):
            uc.mem_write(HOST, struct.pack('<II', abi, size) + bytes(32))
        def exports():
            return bytes(uc.mem_read(EXPORTS, EXPORTS_BYTES))
        # marker absent (zero, all ones, a near miss): seed both defaults and the marker
        for garbage in (0, 0xFFFFFFFF, 0x3146415B, 1):
            uc.mem_write(MASK_BASE, struct.pack('<III', garbage, 0xDEAD_BEEF, 0xCAFEBABE))
            host(); uc.mem_write(EXPORTS, b'\xaa' * EXPORTS_BYTES)
            self.assertEqual(self.call(uc, regs, entry, [HOST, EXPORTS]), [FX_OK, EXPORTS])
            self.assertEqual(self.masks(uc), (MARKER, PHOTO_DEFAULT, VIDEO_DEFAULT), hex(garbage))
            self.assertEqual(struct.unpack('<IIIIQQQQQ', exports()),
                             (PACK_ABI, EXPORTS_BYTES, 0, 0, 0, 0, context, event, pending))
        # marker present: the user's words stay untouched, whatever they are (all-off included)
        for photo, video in ((0, 0), (PHOTO_BITS, VIDEO_BITS), (0x123, 0x456), (0xFFFFFFFF, 0xFFFFFFFF)):
            uc.mem_write(MASK_BASE, struct.pack('<III', MARKER, photo, video))
            host(); uc.mem_write(EXPORTS, b'\xaa' * EXPORTS_BYTES)
            self.assertEqual(self.call(uc, regs, entry, [HOST, EXPORTS]), [FX_OK, EXPORTS])
            self.assertEqual(self.masks(uc), (MARKER, photo, video))
            self.assertEqual(struct.unpack('<II', exports()[:8]), (PACK_ABI, EXPORTS_BYTES))
        # an invalid host is refused before anything is written
        uc.mem_write(MASK_BASE, struct.pack('<III', 0, 0x111, 0x222))
        for args, abi, size in (((0, EXPORTS), PACK_ABI, HOST_BYTES), ((HOST, 0), PACK_ABI, HOST_BYTES),
                                ((HOST, EXPORTS), 2, HOST_BYTES), ((HOST, EXPORTS), PACK_ABI, HOST_BYTES - 4),
                                ((HOST, EXPORTS), 0, HOST_BYTES)):
            host(abi, size); uc.mem_write(EXPORTS, b'\x55' * EXPORTS_BYTES)
            self.assertEqual(self.call(uc, regs, entry, list(args)), [FX_ARGUMENT, args[1]])
            self.assertEqual(self.masks(uc), (0, 0x111, 0x222))
            self.assertEqual(exports(), b'\x55' * EXPORTS_BYTES)
        # the registry callbacks: every registry event is acknowledged, anything else is refused, nothing is pending
        for op in EVENTS + (0, 7, 0x1_0000_0006, 0xFFFFFFFF):  # only the low 32 bits of the event number count
            self.assertEqual(self.call(uc, regs, event, [context, op])[0], FX_OK if (op & 0xFFFFFFFF) in EVENTS else FX_ARGUMENT)
        for op in (0, 1, 6, 0xFFFFFFFF):
            self.assertEqual(self.call(uc, regs, pending, [context, op]), [0, op])  # x1 is left alone
        self.assertEqual(bytes(uc.mem_read(context, 8)), bytes(8))
        # the callbacks are code and the context is data, both inside the EXEC slot area the loader checks
        for address in (event, pending, context):
            self.assertEqual(address & 3, 0)
            self.assertTrue(SLOT + AREA_BEGIN <= address < SLOT + INIT_OFFSET + INIT_SIZE, hex(address))

    def test_init_writes_both_masks_before_the_marker(self):
        """Ruling U-4: the marker is the commit point. The entry stores the photo mask, then the video mask,
        then the marker, so an interruption after either mask store leaves the marker absent (the next cold
        boot seeds again) and a present marker always means both masks are already in place."""
        uc, regs = self.unicorn()
        import unicorn
        HOST, EXPORTS = 0x60000000, 0x60000100
        entry = SLOT + INIT_OFFSET
        uc.mem_write(HOST, struct.pack('<II', PACK_ABI, HOST_BYTES) + bytes(32))
        stores, before = [], []

        def on_store(uc_, access, address, size, value, data):
            # Unicorn raises the write hook before the store lands: each snapshot is the record as it
            # stands right before this store, i.e. right after the previous one
            stores.append((address, size, value))
            before.append(self.masks(uc_))

        uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, on_store, begin=MASK_BASE, end=MASK_BASE + 11)
        # marker absent: photo, video, marker, in that order, and nothing else touches the record
        for garbage in (0, 0xFFFFFFFF, 0x3146415B, 1):
            stores.clear(); before.clear()
            uc.mem_write(MASK_BASE, struct.pack('<III', garbage, 0xDEAD_BEEF, 0xCAFEBABE))
            self.assertEqual(self.call(uc, regs, entry, [HOST, EXPORTS]), [FX_OK, EXPORTS])
            self.assertEqual(stores, INIT_SEED_WRITES, hex(garbage))
            # the record after each of the three stores shows the commit rule: the marker word is still
            # the garbage value until both masks are in place, and it is written exactly once, last
            after = before[1:] + [self.masks(uc)]
            self.assertEqual(after, [(garbage, PHOTO_DEFAULT, 0xCAFEBABE), (garbage, PHOTO_DEFAULT, VIDEO_DEFAULT),
                                     (MARKER, PHOTO_DEFAULT, VIDEO_DEFAULT)], hex(garbage))
            for marker, _, _ in after[:-1]:
                self.assertNotEqual(marker, MARKER, 'the marker went in before both masks')
            self.assertEqual([a for a, _, _ in stores].count(MASK_BASE), 1)
        # marker present: the skip branch is taken, so no store reaches the record at all (all-off included)
        for photo, video in ((0, 0), (PHOTO_BITS, VIDEO_BITS), (0x123, 0x456)):
            stores.clear()
            uc.mem_write(MASK_BASE, struct.pack('<III', MARKER, photo, video))
            self.assertEqual(self.call(uc, regs, entry, [HOST, EXPORTS]), [FX_OK, EXPORTS])
            self.assertEqual(stores, [])
            self.assertEqual(self.masks(uc), (MARKER, photo, video))
        # an invalid host is refused before the seed block: nothing reaches the record
        for abi, size in ((2, HOST_BYTES), (PACK_ABI, HOST_BYTES - 4)):
            stores.clear()
            uc.mem_write(MASK_BASE, struct.pack('<III', 0, 0x111, 0x222))
            uc.mem_write(HOST, struct.pack('<II', abi, size) + bytes(32))
            self.assertEqual(self.call(uc, regs, entry, [HOST, EXPORTS]), [FX_ARGUMENT, EXPORTS])
            self.assertEqual(stores, [])
        self.assertEqual(self.masks(uc), (0, 0x111, 0x222))

    def test_write_handler_filters_writes_and_returns(self):
        uc, regs = self.unicorn()
        entry = SLOT + HANDLER_OFFSET
        uc.mem_write(MASK_BASE, struct.pack('<III', MARKER, 0x111, 0x222))
        # garbage input is filtered by the two bit sets, written, and returned
        self.assertEqual(self.call(uc, regs, entry, [0xFFFFFFFF, 0xFFFFFFFF]), [PHOTO_BITS, VIDEO_BITS])
        self.assertEqual(self.masks(uc), (MARKER, PHOTO_BITS, VIDEO_BITS))
        # zero is a legal value for both domains
        self.assertEqual(self.call(uc, regs, entry, [0, 0]), [0, 0])
        self.assertEqual(self.masks(uc), (MARKER, 0, 0))
        # the domains are filtered independently; the defaults pass through unchanged
        for photo, video in ((PHOTO_BITS, 0), (0, VIDEO_BITS), (PHOTO_DEFAULT, VIDEO_DEFAULT), (0x600, 0x6F2), (0x1FF, 0x200),
                             (PHOTO_BITS ^ 1, VIDEO_BITS ^ 0x400), (0xA5F0, 0xF0F0)):
            self.assertEqual(self.call(uc, regs, entry, [photo, video]), [photo & PHOTO_BITS, video & VIDEO_BITS])
            self.assertEqual(self.masks(uc), (MARKER, photo & PHOTO_BITS, video & VIDEO_BITS))
        # the upper halves of the argument registers never reach the stores or the results
        self.assertEqual(self.call(uc, regs, entry, [0xDEAD_BEEF_0000_0123, 0x1234_5678_8000_0456]), [0x123 & PHOTO_BITS, 0x456 & VIDEO_BITS])
        self.assertEqual(self.masks(uc), (MARKER, 0x123 & PHOTO_BITS, 0x456 & VIDEO_BITS))
        # the marker word at the record base is never written by the handler
        self.assertEqual(bytes(uc.mem_read(MASK_BASE - 4, 4)), bytes(4))
        self.assertEqual(struct.unpack('<I', uc.mem_read(MASK_BASE, 4))[0], MARKER)

    def test_area_replaces_the_stub_with_routines_and_nop_fill(self):
        if not BLOB.is_file():
            self.skipTest('vendor snapshot missing (local inputs)')
        arena = BLOB.read_bytes()
        self.assertEqual(hashlib.sha256(arena).hexdigest(), ARENA_SHA256)
        area = build_area(self.init, self.handler)
        self.assertEqual(len(area), AREA_END - AREA_BEGIN)
        self.assertEqual(area[:INIT_SIZE], self.init)
        self.assertEqual(area[HANDLER_OFFSET - AREA_BEGIN:HANDLER_OFFSET - AREA_BEGIN + HANDLER_SIZE], self.handler)
        for off in (list(range(INIT_SIZE, HANDLER_OFFSET - AREA_BEGIN, 4))
                    + list(range(HANDLER_OFFSET - AREA_BEGIN + HANDLER_SIZE, len(area), 4))):
            self.assertEqual(word(area, off), NOP, f'pad word at +{off:#x}')
        blob = relocate(arena, self.data, area)
        self.assertEqual(blob[AREA_BEGIN:AREA_END], area)
        # the original stub is gone: none of its instruction words survives inside the area. The two movk words
        # that build the upper half of 0xA03D49D08 (f2a07a89, f2c00149) are also how the entry builds 0xA03D49D04,
        # so they are the only stub words allowed to reappear, and only inside the entry unit.
        stub = {arena[o:o + 4] for o in range(AREA_BEGIN, STUB_END, 4)}
        entry_words = {area[o:o + 4] for o in range(0, INIT_SIZE, 4)}
        self.assertEqual(stub & {area[o:o + 4] for o in range(0, len(area), 4)} - entry_words, set(), 'a toggle stub word survived')
        self.assertEqual(stub & entry_words, {bytes.fromhex('89 7a a0 f2'), bytes.fromhex('49 01 c0 f2')})
        md = capstone()
        if md is not None:  # the whole relocated area and the three segments decode without an illegal word
            for begin, end in ((AREA_BEGIN, AREA_END),) + tuple((a, a + size) for _, a, size in SEGMENTS):
                disassemble(md, blob, SLOT, begin, end)
        # no branch of the three segments enters the area, so replacing the stub breaks nothing
        for name, a, size in SEGMENTS:
            for off in range(a, a + size, 4):
                target = pc_target(word(blob, off), SLOT + off)
                self.assertFalse(target is not None and SLOT + AREA_BEGIN <= target < SLOT + AREA_END, f'{name} +{off:#x} enters the area')
        # the 35 re-encoded words sit unchanged in the final blob and the rest of the arena is byte-identical
        changed = {hexint(e['offset']) for e in self.data['branches']['reencode']}
        self.assertTrue(all(not (AREA_BEGIN <= o < AREA_END) for o in changed))
        self.assertEqual([o for o in range(0, AREA_BEGIN, 4) if blob[o:o + 4] != arena[o:o + 4]], sorted(o for o in changed if o < AREA_BEGIN))
        self.assertEqual([o for o in range(AREA_END, len(arena), 4) if blob[o:o + 4] != arena[o:o + 4]], sorted(o for o in changed if o >= AREA_END))


class SpAfArenaGuards(unittest.TestCase):
    def setUp(self):
        self.assertTrue(ARENA.is_file(), f'{ARENA.relative_to(ROOT)} is missing')
        self.data = json.loads(ARENA.read_text(encoding='utf-8'))

    def test_data_file_carries_no_arena_bytes(self):
        if not VENDOR.is_dir():
            self.skipTest('vendor snapshot missing')
        arena = BLOB.read_bytes().hex()
        spans = b''.join(bytes.fromhex(s['bytes']) for s in
                         json.loads((VENDOR / 'data' / 'af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']).hex()
        for where, value in leaves(self.data):
            if not isinstance(value, str) or where.endswith('sha256'):
                continue
            digits = re.sub(r'^0[xX]', '', value)
            if re.fullmatch(r'[0-9a-fA-F]+', digits) and len(digits) % 2 == 0:
                self.assertLessEqual(len(digits) // 2, 8, f'sp-af-arena.json{where} carries more than 8 bytes')
            if len(digits) >= 16:
                self.assertNotIn(digits.lower(), arena, f'sp-af-arena.json{where} copies arena bytes')
                self.assertNotIn(digits.lower(), spans, f'sp-af-arena.json{where} copies span bytes')

    def test_document_carries_the_relocation_evidence(self):
        self.assertTrue(DOC.is_file(), f'{DOC.relative_to(ROOT)} is missing')
        text = DOC.read_text(encoding='utf-8')
        self.assertRegex(text, r'(?m)^## 搬迁', 'the relocation section heading is missing')
        body = text[text.index('## 搬迁'):]
        for token in ('0x401E4000', '0x409B0000', '0x40E236B0', '0x403852C8', '0x401E4500', '0x3146415A', '0x5F0', '0x6F0',
                      '0x5FF', '0x6F1', '0x409B03E0', '0x409B04A0', '0x40DFF688', '0x403852C4', '0x40F414F0', '1430FCD5',
                      '14067D47', '942F4C15', 'FX_CALL_AAPCS64', 'FxNativePackEntry', '0xA03D49D08', '0xA03D49D0C'):
            self.assertIn(token, body, token)
        headings = {line.lstrip('#').strip() for line in body.splitlines() if line.startswith('#')}
        checked = 0
        for node in nodes(self.data):
            evidence = node.get('evidence') if isinstance(node, dict) else None
            if isinstance(evidence, dict):
                self.assertEqual(evidence['doc'], 'docs/plugins/sp_af-addresses.md')
                self.assertIn(evidence['section'], headings, f'relocation heading missing: {evidence["section"]}')
                checked += 1
        self.assertGreaterEqual(checked, 6)
        # the Z9 target table in the document carries the counts the arena bytes give
        if BLOB.is_file():
            external, _ = split_branches(BLOB.read_bytes(), ORIG)
            counts = {}
            for n, _, k, _, t in external:
                if n == 'z9_slice':
                    counts[t] = counts.get(t, 0) + 1
            self.assertEqual(counts, Z9_TARGETS)
            rows = [l.strip() for l in body.splitlines() if l.startswith('| 0x40')]
            self.assertEqual(rows, ['| 0x%s | %d |' % (format(t, 'X'), c) for t, c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))])


if __name__ == '__main__':
    unittest.main()
