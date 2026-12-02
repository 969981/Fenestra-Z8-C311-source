"""Pin the sp_af persistence semantics: legal bit sets, the gate's mode-to-bit table, row names and read filtering.

Every number in host/data/sp-af-persist.json is recomputed from the vendor
span bytes, the stock locale tables, the engine gate and the two SP checkbox
page functions that own the tables; nothing is trusted because the document or
the data file says so.
"""
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))

from z8_native_profile import BASE, STOCK_SHA256

PERSIST = ROOT / 'host/data/sp-af-persist.json'
ARENA = ROOT / 'host/data/sp-af-arena.json'
DOC = ROOT / 'docs/plugins/sp_af-addresses.md'
VENDOR = ROOT / 'vendor/SP-z8-spd-v36lite'
LOCK = ROOT / 'vendor/SP-z8-spd-v36lite.lock.json'
STOCK = ROOT / 'inputs/z8-c311-main.bin'
TOOLS = ROOT.parent.parent / 'tools'
LLVM = TOOLS / 'LLVM-19.1.5-Linux-X64/bin'
SCHEMA = 'fenestra.sp-af-persist/v1'
PHOTO_BITS, VIDEO_BITS = 0x5FF, 0x6F1
PHOTO_DEFAULT, VIDEO_DEFAULT, MARKER = 0x5F0, 0x6F0, 0x3146415A
MASK_BASE = 0x0A03D49D04
PHOTO_ADDR, VIDEO_ADDR = 0x0A03D49D08, 0x0A03D49D0C
PAGE_DATA = dict(file_offset=0x3119498, va=0x43279498, bytes=5564)
ROW_RECORD = dict(bytes=44, text=0, row_id=0x18)
PHOTO_RECORDS, VIDEO_RECORDS = 0xE5C, 0x130C
PHOTO_IDS, PHOTO_BITS_AT, VIDEO_IDS, VIDEO_BITS_AT = 0x1068, 0x1090, 0x1478, 0x1494
GATE_VA, GATE_END, GATE_SPAN_OFFSET, GATE_EXIT = 0x40F41100, 0x40F41204, 0x7FE4, 0x40F18DFC
# the SP checkbox page functions that own the two tables of each page (docs/plugins/sp_af-addresses.md, conclusion 2)
FILL_VA, FILL_END = 0x40F41394, 0x40F41438        # fills the rows: page number -> mask word, bit table, row id table, count
TOGGLE_VA, TOGGLE_VA_END = 0x40F4143C, 0x40F414EC  # flips bit i after checking record i carries row id i
LITERAL_VA = 0x40F414F8                            # mask base literal, then the four table pointers at +8, +16, +24, +32
BIG_SPAN_OFFSET, BIG_SPAN_VA = 0xDD911C, 0x40F3911C
LOCALE = dict(languages=36, strings=3136, table_directory_file=0x311C5A0, blob_directory_file=0x387AF58)
# the expected page: bit -> (photo row id, photo text, video row id, video text) with 0 for an absent domain
EXPECTED_ROWS = {
    0x001: (0x350E, 0x2D7, 0x3510, 0x2D7), 0x002: (0x350A, 0x6F4, 0, 0), 0x004: (0x350B, 0x6F5, 0, 0),
    0x008: (0x350C, 0x6F6, 0, 0), 0x010: (0x3507, 0x5A4, 0x3511, 0x5A4), 0x020: (0x3508, 0x5A5, 0x3512, 0x5A5),
    0x040: (0x35B1, 0x7EC, 0x35B3, 0x7EC), 0x080: (0x35B2, 0x7ED, 0x35B4, 0x7ED), 0x100: (0x350D, 0x2D8, 0, 0),
    0x200: (0, 0, 0x3513, 0x1EE), 0x400: (0x3509, 0x2D9, 0x3514, 0x2D9)}
# (domain, mode, sub_mode) -> bit, as the consumer map's table records it
EXPECTED_GATE = {('both', 1, None): 0x1, ('photo', 2, 0): 0x2, ('photo', 2, 1): 0x4, ('photo', 2, 2): 0x8,
                 ('both', 3, None): 0x10, ('both', 4, None): 0x20, ('photo', 5, None): 0x100,
                 ('both', 6, None): 0x400, ('video', 0xB, None): 0x200, ('both', 0xC, None): 0x40,
                 ('both', 0xD, None): 0x80}


def hexint(value):
    return int(value, 16) if isinstance(value, str) else value


def platform_enum(name):
    """Value of `name` in the C enum that declares it in include/fenestra_platform.h (the core's wire contract)."""
    text = (ROOT / 'include/fenestra_platform.h').read_text(encoding='utf-8')
    for body in re.findall(r'enum\s*\{([^}]*)\}', text):
        value = 0
        for item in body.split(','):
            item = item.strip().removesuffix('u')
            if '=' in item:
                key, assigned = item.split('=')
                value = int(assigned, 0)
            else:
                key = item
            if key.strip() == name:
                return value
            value += 1
    raise AssertionError(f'{name} is not an enum constant of fenestra_platform.h')


def leaves(node, path=''):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from leaves(value, f'{path}/{key}')
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from leaves(value, f'{path}/{index}')
    else:
        yield path, node


def page_span():
    spans = json.loads((VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
    row = next(s for s in spans if int(s['file_offset'], 16) == PAGE_DATA['file_offset'])
    data = bytes.fromhex(row['bytes'])
    assert (len(data), int(row['va'], 16)) == (PAGE_DATA['bytes'], PAGE_DATA['va'])
    return data


def records(data, begin, count):
    """(text id, row id) of the 44-byte page row records at begin."""
    return [(hexint(struct.unpack_from('<I', data, begin + i * ROW_RECORD['bytes'] + ROW_RECORD['text'])[0]),
             hexint(struct.unpack_from('<I', data, begin + i * ROW_RECORD['bytes'] + ROW_RECORD['row_id'])[0]))
            for i in range(count)]


def table(data, at, count):
    return list(struct.unpack_from(f'<{count}I', data, at))


def locale_strings(blob, identifiers, language):
    tables = struct.unpack_from(f'<{LOCALE["languages"]}Q', blob, LOCALE['table_directory_file'])
    pools = struct.unpack_from(f'<{LOCALE["languages"]}Q', blob, LOCALE['blob_directory_file'])
    offsets = struct.unpack_from(f'<{LOCALE["strings"] + 1}i', blob, tables[language] - BASE)
    pool = pools[language] - BASE
    return {ident: blob[pool + offsets[ident]:pool + offsets[ident + 1]].decode('utf-16le') for ident in identifiers}


def capstone():
    if importlib.util.find_spec('capstone') is None:
        raise unittest.SkipTest('capstone is not installed')
    import capstone
    return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)


def gate_instructions():
    """The 65 gate instructions decoded by capstone from the big span, as (va, mnemonic, operands)."""
    spans = json.loads((VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
    big = next(s for s in spans if int(s['file_offset'], 16) == BIG_SPAN_OFFSET)
    assert int(big['va'], 16) == BIG_SPAN_VA
    code = bytes.fromhex(big['bytes'])[GATE_SPAN_OFFSET:GATE_SPAN_OFFSET + (GATE_END - GATE_VA)]
    md = capstone()
    out = []
    for ins in md.disasm(code, GATE_VA):
        operand = re.sub(r'#', '', ins.op_str)
        out.append((ins.address, ins.mnemonic, operand))
    assert out[-1][0] == GATE_END - 4 and out[-1] == (GATE_END - 4, 'b', hex(GATE_EXIT)) and len(out) == 65
    return out


def function_instructions(va, end):
    """(va, mnemonic, operands) of one SP function decoded by capstone from the big span."""
    spans = json.loads((VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
    big = next(s for s in spans if int(s['file_offset'], 16) == BIG_SPAN_OFFSET)
    code = bytes.fromhex(big['bytes'])
    out = [(ins.address, ins.mnemonic, re.sub(r'#', '', ins.op_str)) for ins in capstone().disasm(code[va - BIG_SPAN_VA:end - BIG_SPAN_VA], va)]
    assert [va for va, _, _ in out] == list(range(va, end, 4)), 'every word of the function decodes'
    return out


def literal_words(count):
    spans = json.loads((VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
    big = next(s for s in spans if int(s['file_offset'], 16) == BIG_SPAN_OFFSET)
    return list(struct.unpack_from(f'<{count}Q', bytes.fromhex(big['bytes']), LITERAL_VA - BIG_SPAN_VA))


def decode_fill(instructions):
    """page id -> (mask word offset from the base literal, bit table literal, row id table literal, row count)."""
    table = {}
    for at, (va, mnemonic, operand) in enumerate(instructions):
        if mnemonic != 'cmp' or not operand.startswith('w8, '):
            continue  # the page number is the half word at [x19, 2]
        block = []
        for _, m, o in instructions[at + 1:]:
            if m == 'cmp' and o.startswith('w8, '):
                break
            block.append((m, o))
        def one(mn, prefix):
            return next(o[len(prefix):] for m, o in block if m == mn and o.startswith(prefix))
        table[int(operand.split(', ')[1], 0)] = dict(word=int(one('ldr', 'w20, [x9, ').removesuffix(']')), bits=int(one('ldr', 'x21, 0x'), 16),
                                                     ids=int(one('ldr', 'x22, 0x'), 16), count=int(one('mov', 'w23, '), 0))
    return table


def decode_gate(instructions):
    """(domain, mode, sub_mode) -> bit straight from the gate's compare/branch/mov structure."""
    at = {va: (mnemonic, operand) for va, mnemonic, operand in instructions}
    tail = GATE_VA + 0xE4
    assert at[tail][0] == 'ldr' and at[GATE_VA] == ('mov', 'w8, wzr') and at[GATE_VA + 4] == ('cmp', 'w0, 0xd')
    assert at[tail + 0x1C][0] == 'b' and at[tail + 0x1C][1] == hex(GATE_EXIT)
    table = {}
    for va, (mnemonic, operand) in at.items():
        if mnemonic != 'cmp' or not operand.startswith('w0, '):
            continue
        mode = int(operand.split(', ')[1], 0)
        branch = at[va + 4]
        if branch[0] == 'b.eq':
            block = int(branch[1], 0)
        elif branch[0] == 'b.ne' and branch[1] == hex(tail):
            block = va + 8  # the last mode of the chain (0xd) falls through to its own block
        else:
            continue  # the leading "mode > 0xd" compare branches with b.hi
        # walk the block up to the unconditional branch back to the tail (mode 2 has an internal plain b before it)
        steps = []
        cursor = block
        while cursor != tail and not (at[cursor][0] == 'b' and int(at[cursor][1], 0) == tail):
            steps.append(at[cursor])
            cursor += 4
        assert cursor == tail or at[cursor][0] == 'b'
        domain = 'both'
        if steps[0][0] == 'cbnz' and steps[0][1] == 'w24, ' + hex(tail):
            domain, steps = 'photo', steps[1:]
        elif steps[0][0] == 'cmp' and steps[0][1] == 'w24, 1':
            assert steps[1][0] == 'b.ne' and steps[1][1] == hex(tail)
            domain, steps = 'video', steps[2:]
        moves = [s for s in steps if s[0] == 'mov' and s[1].startswith('w8, ')]
        if any(s[0] == 'lsl' for s in steps):
            # mode 2: w8 = 2 << w9 for w9 in 0..bound
            bound = next(int(s[1].split(', ')[1], 0) for s in steps if s[0] == 'cmp' and s[1].startswith('w9, '))
            assert moves[0][1] == 'w8, 2'
            for sub in range(bound + 1):
                table[(domain, mode, sub)] = 2 << sub
        else:
            assert len(moves) == 1 and moves[0][1].startswith('w8, ')
            table[(domain, mode, None)] = int(moves[0][1].split(', ')[1], 0)
    return table


def document_gate():
    """The mode-to-bit rows of the consumer map's Markdown table: {(domain, mode, sub_mode): bit}."""
    text = DOC.read_text(encoding='utf-8')
    body = text[text.index('| 模式号 w0 | 位 w8 | 条件 |'):]
    body = body[:body.index('\n\n')]
    table = {}
    for line in body.splitlines()[2:]:
        cells = [c.strip() for c in line.strip('|').split('|')]
        if cells[0] == '其余':
            assert cells[1:] == ['0', '无'], 'modes outside the table give bit 0'
            continue
        mode = int(cells[0], 16)
        bits = [int(b, 16) for b in re.findall(r'0x[0-9a-fA-F]+', cells[1])]
        if cells[2] == '无':
            table[('both', mode, None)] = bits[0]
        else:
            domain = 'photo' if 'w24 为 0' in cells[2] else 'video'
            for sub, bit in enumerate(bits):
                table[(domain, mode, sub if len(bits) > 1 else None)] = bit
    return table


class SpAfPersist(unittest.TestCase):
    def setUp(self):
        self.assertTrue(PERSIST.is_file(), f'{PERSIST.relative_to(ROOT)} is missing')
        self.data = json.loads(PERSIST.read_text(encoding='utf-8'))

    def vendor(self):
        if not VENDOR.is_dir():
            self.skipTest('vendor snapshot missing (local inputs)')
        raw = (VENDOR / 'data/af0447-spans-lite.json').read_bytes()
        if LOCK.is_file():
            lock = json.loads(LOCK.read_text(encoding='utf-8'))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), lock['files']['data/af0447-spans-lite.json']['sha256'])
        return page_span()

    def test_schema_bit_sets_and_defaults(self):
        data = self.data
        self.assertEqual(data['schema'], SCHEMA)
        self.assertEqual(hexint(data['slot']), 0x409B0000)
        self.assertEqual((hexint(data['photo_bits']), hexint(data['video_bits'])), (PHOTO_BITS, VIDEO_BITS))
        defaults = data['defaults']
        self.assertEqual((hexint(defaults['marker']), hexint(defaults['marker_address'])), (MARKER, MASK_BASE))
        self.assertEqual((hexint(defaults['photo']), hexint(defaults['photo_address'])), (PHOTO_DEFAULT, PHOTO_ADDR))
        self.assertEqual((hexint(defaults['video']), hexint(defaults['video_address'])), (VIDEO_DEFAULT, VIDEO_ADDR))
        # the defaults are the stock seven-mode behaviour: every shared bit plus each domain's own; single point off
        self.assertEqual(PHOTO_DEFAULT & PHOTO_BITS, PHOTO_DEFAULT)
        self.assertEqual(VIDEO_DEFAULT & VIDEO_BITS, VIDEO_DEFAULT)
        self.assertEqual((PHOTO_DEFAULT | VIDEO_DEFAULT) & (PHOTO_BITS & VIDEO_BITS), (PHOTO_BITS & VIDEO_BITS) & ~1,
                         'the defaults set every shared mode except single point')
        self.assertEqual((PHOTO_DEFAULT & 1, VIDEO_DEFAULT & 1), (0, 0), 'the defaults leave single-point detection off')

    def test_bit_tables_match_the_span_bytes(self):
        data = self.vendor()
        photo, video = table(data, PHOTO_BITS_AT, 10), table(data, VIDEO_BITS_AT, 7)
        self.assertEqual(photo, [1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x400])
        self.assertEqual(video, [1, 0x10, 0x20, 0x40, 0x80, 0x200, 0x400])
        for bits, name, legal in ((photo, 'photo', PHOTO_BITS), (video, 'video', VIDEO_BITS)):
            value = 0
            for bit in bits:
                value |= bit
            self.assertEqual(value, legal)
            self.assertEqual(hexint(self.data[f'{name}_bits']), legal)
            self.assertEqual([hexint(b) for b in self.data[f'{name}_table']], bits)
        self.assertEqual((self.data['domains']['photo']['bit_table']['rows'], self.data['domains']['video']['bit_table']['rows']), (10, 7))
        for name, at in (('photo', PHOTO_BITS_AT), ('video', VIDEO_BITS_AT)):
            where = self.data['domains'][name]['bit_table']
            self.assertEqual((hexint(where['va']), hexint(where['span_offset'])), (PAGE_DATA['va'] + at, at))
        # domain split: six shared bits, four photo-only, one video-only
        self.assertEqual(set(photo) & set(video), {0x1, 0x10, 0x20, 0x40, 0x80, 0x400})
        self.assertEqual(set(photo) - set(video), {0x2, 0x4, 0x8, 0x100})
        self.assertEqual(set(video) - set(photo), {0x200})

    def test_row_records_and_row_id_tables_match_the_span(self):
        data = self.vendor()
        photo, video = records(data, PHOTO_RECORDS, 10), records(data, VIDEO_RECORDS, 7)
        self.assertEqual([r for _, r in photo], table(data, PHOTO_IDS, 10))
        self.assertEqual([r for _, r in video], table(data, VIDEO_IDS, 7))
        # the bit tables are parallel to the row id tables: row i of the page toggles bit i
        expected = {}
        for (text, row), bit in zip(photo, table(data, PHOTO_BITS_AT, 10)):
            expected[bit] = [row, text, 0, 0]
        for (text, row), bit in zip(video, table(data, VIDEO_BITS_AT, 7)):
            expected.setdefault(bit, [0, 0, 0, 0])[2:] = [row, text]
        self.assertEqual({bit: tuple(v) for bit, v in expected.items()}, EXPECTED_ROWS)
        rows = self.data['rows']
        self.assertEqual([hexint(r['bit']) for r in rows], sorted(EXPECTED_ROWS), 'one row per bit, bit order')
        for row in rows:
            p, v = row['photo'] or {}, row['video'] or {}
            self.assertEqual((hexint(p.get('row_id', 0)), hexint(p.get('text', 0)), hexint(v.get('row_id', 0)), hexint(v.get('text', 0))),
                             EXPECTED_ROWS[hexint(row['bit'])])
            photo_only = hexint(row['bit']) in (0x2, 0x4, 0x8, 0x100)
            video_only = hexint(row['bit']) == 0x200
            self.assertEqual(row['video'] is None, photo_only)
            self.assertEqual(row['photo'] is None, video_only)
            self.assertEqual(row['domains'], ['photo', 'video'] if not (photo_only or video_only) else
                             ['photo'] if photo_only else ['video'])
        for name, at, count, begin in (('photo', PHOTO_IDS, 10, PHOTO_RECORDS), ('video', VIDEO_IDS, 7, VIDEO_RECORDS)):
            domain = self.data['domains'][name]
            self.assertEqual((hexint(domain['row_id_table']['va']), hexint(domain['row_id_table']['span_offset'])),
                             (PAGE_DATA['va'] + at, at))
            self.assertEqual((hexint(domain['row_records']['span_offset']), domain['row_records']['count']),
                             (begin, count))
        record = self.data['source']['row_record']
        self.assertEqual((record['bytes'], record['text'], record['row_id']), (ROW_RECORD['bytes'], ROW_RECORD['text'], ROW_RECORD['row_id']))

    def test_display_names_are_the_stock_locale_strings(self):
        self.vendor()
        if not STOCK.is_file():
            self.skipTest('stock image missing (local inputs)')
        blob = STOCK.read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), STOCK_SHA256)
        source = self.data['source']
        self.assertEqual((hexint(source['page_data']['file_offset']), hexint(source['page_data']['va']), source['page_data']['bytes']),
                         (PAGE_DATA['file_offset'], PAGE_DATA['va'], PAGE_DATA['bytes']))
        self.assertEqual((source['locale']['stock_main_sha256'], source['locale']['languages'], source['locale']['strings'],
                          hexint(source['locale']['table_directory_file']), hexint(source['locale']['blob_directory_file'])),
                         (STOCK_SHA256, LOCALE['languages'], LOCALE['strings'], LOCALE['table_directory_file'], LOCALE['blob_directory_file']))
        identifiers = sorted({hexint(r[d]['text']) for r in self.data['rows'] for d in ('photo', 'video') if r[d]})
        for key, language in (('label', source['locale']['label_language']), ('label_en', source['locale']['reference_language'])):
            strings = locale_strings(blob, identifiers, language)
            for row in self.data['rows']:
                # a dual-domain row shows one name, so both of its SP rows must carry the same stock text id
                texts = {hexint(row[d]['text']) for d in ('photo', 'video') if row[d]}
                self.assertEqual(len(texts), 1, row)
                self.assertEqual(row[key], strings[texts.pop()], (row['bit'], key))
        self.assertEqual(self.data['rows'][0]['label_en'], 'Single-point AF')
        self.assertEqual(self.data['rows'][9]['label_en'], 'Subject-tracking AF')

    def test_gate_mode_table_decodes_from_the_span_bytes(self):
        self.vendor()
        decoded = decode_gate(gate_instructions())
        self.assertEqual(decoded, EXPECTED_GATE)
        listed = {(g['domain'], g['mode'], g.get('sub_mode')): hexint(g['bit']) for g in self.data['gate_modes']}
        self.assertEqual(listed, EXPECTED_GATE, 'the data file lists every gate entry')
        # the gate's bits per domain are exactly the page's bit tables
        for domain, bits in (('photo', 0x5FF), ('video', 0x6F1)):
            union = 0
            for (d, _, _), bit in decoded.items():
                if d == domain or d == 'both':
                    union |= bit
            self.assertEqual(union, bits)
        gate = self.data['source']['engine_gate']
        self.assertEqual((hexint(gate['va']), hexint(gate['end']), hexint(gate['span_offset']), gate['bytes'],
                          hexint(gate['big_span']['file_offset']), hexint(gate['big_span']['va'])),
                         (GATE_VA, GATE_END, GATE_SPAN_OFFSET, GATE_END - GATE_VA, BIG_SPAN_OFFSET, BIG_SPAN_VA))
        # every row records the gate modes that select its bit in each domain it covers
        for row in self.data['rows']:
            bit, modes = hexint(row['bit']), {}
            for (domain, mode, sub), value in decoded.items():
                if value == bit:
                    for d in (('photo', 'video') if domain == 'both' else (domain,)):
                        modes.setdefault(d, set()).add((mode, sub))
            for domain in ('photo', 'video'):
                side = row[domain]
                if side is None:
                    self.assertNotIn(domain, modes, (row['bit'], domain))
                    continue
                self.assertEqual(modes[domain], {(side['mode'], side.get('sub_mode'))}, (row['bit'], domain))

    def test_pages_tables_and_record_layout_come_from_the_sp_page_functions(self):
        """The page ids, the four table pointers, the row counts and the 44-byte record layout are read from the
        SP functions that use them (fill 0x40F41394, toggle 0x40F4143C), not from the data file."""
        self.vendor()
        fill = function_instructions(FILL_VA, FILL_END)
        self.assertEqual(fill[0][0], FILL_VA)
        self.assertIn(('ldrh', 'w8, [x19, 2]'), [(m, o) for _, m, o in fill])  # the page number selects the tables
        literals = literal_words(5)
        self.assertEqual(literals[0], 0x0A03D49D04, 'the mask base literal of both functions')
        pages = decode_fill(fill)
        self.assertEqual(sorted(pages), [0x1AB, 0x1B1])
        # the fill loop tests bit table[i] against the mask word, i in 0..count-1, then builds the rows from the row id table
        loop = [(m, o) for va, m, o in fill if 0x40F413F4 <= va <= 0x40F4140C]
        self.assertEqual(loop, [('mov', 'w10, w23'), ('ldr', 'w11, [x21], 4'), ('tst', 'w20, w11'), ('cset', 'w12, ne'),
                                ('str', 'w12, [x9], 4'), ('subs', 'w10, w10, 1'), ('b.ne', '0x40f413f8')])
        self.assertEqual([('ldr', 'x9, 0x40f414f8')], [(m, o) for _, m, o in fill if m == 'ldr' and o.startswith('x9, 0x')])
        for name, page_id, word, bit_at, id_at, count in (('photo', 0x1AB, 4, 1, 2, 10), ('video', 0x1B1, 8, 3, 4, 7)):
            page = pages[page_id]
            self.assertEqual((page['word'], page['count']), (word, count), name)
            self.assertEqual((page['bits'], page['ids']), (LITERAL_VA + 8 * bit_at, LITERAL_VA + 8 * id_at), name)
            domain = self.data['domains'][name]
            self.assertEqual(hexint(domain['page_id']), page_id, name)
            self.assertEqual((hexint(domain['bit_table']['va']), hexint(domain['bit_table']['rows'])), (literals[bit_at], count), name)
            self.assertEqual(hexint(domain['row_id_table']['va']), literals[id_at], name)
            # the literal values are the table addresses inside the page data span, where the bit tables were read above
            self.assertEqual(literals[bit_at], PAGE_DATA['va'] + (PHOTO_BITS_AT if name == 'photo' else VIDEO_BITS_AT))
            self.assertEqual(literals[id_at], PAGE_DATA['va'] + (PHOTO_IDS if name == 'photo' else VIDEO_IDS))
            self.assertEqual((hexint(domain['bit_table']['span_offset']), hexint(domain['row_id_table']['span_offset'])),
                             (literals[bit_at] - PAGE_DATA['va'], literals[id_at] - PAGE_DATA['va']))
        # the toggle function: record i is 44 bytes, its row id sits at +0x18 and must equal row id table[i]; the
        # row index is bounded by the page's row count; the mask word is base+4 (photo) or base+8 (video)
        toggle = function_instructions(TOGGLE_VA, TOGGLE_VA_END)
        ops = [(m, o) for _, m, o in toggle]
        self.assertIn(('mov', 'w9, 0x2c'), ops)
        self.assertIn(('umaddl', 'x8, w20, w9, x8'), ops)
        self.assertIn(('ldr', 'w8, [x8, 0x18]'), ops)
        self.assertEqual(self.data['source']['row_record']['bytes'], 44)
        self.assertEqual(hexint(self.data['source']['row_record']['row_id']), 0x18)
        self.assertIn(('ldr', 'w9, [x23, w20, uxtw 2]'), ops)   # row id table[i]
        self.assertIn(('ldr', 'w10, [x22, w20, uxtw 2]'), ops)  # bit table[i]: the tables are index-parallel
        self.assertIn(('cmp', 'w8, w9'), ops)
        for count in (10, 7):
            at = next(i for i, (m, o) in enumerate(ops) if m == 'cmp' and o.startswith('w20, ') and int(o.split(', ')[1], 0) == count)
            self.assertEqual(ops[at + 1][0], 'b.hs', 'a row index past the page is refused')
        # x21 starts at the mask base literal and moves to base+4 (photo) or base+8 (video) before the store
        self.assertEqual(ops[ops.index(('ldr', 'x21, 0x40f414f8')) + 1], ('cmp', 'w8, 0x1ab'))
        self.assertIn(('add', 'x21, x21, 4'), ops)
        self.assertIn(('add', 'x21, x21, 8'), ops)
        self.assertEqual([o for m, o in ops if m == 'eor'], ['w11, w11, w10'])
        self.assertIn(('str', 'w11, [x21]'), ops)  # the one stock-page write path the plugin replaces
        # the same mask base literal as the fill function; the flipped word is the one the page's rows show
        self.assertEqual(literal_words(5)[0], 0x0A03D49D04)
        self.assertEqual(self.data['domains']['photo']['w24'], 0)
        self.assertEqual(self.data['domains']['video']['w24'], 1)

    def test_document_gate_table_agrees_with_the_span(self):
        self.vendor()
        self.assertEqual(document_gate(), EXPECTED_GATE)
        text = DOC.read_text(encoding='utf-8')
        for token in ('0x4327A528', '0x4327A92C', '并集 0x5FF', '并集 0x6F1', '0x2、0x4、0x8、0x100 只在照片表', '0x200 只在视频表',
                      '0x409B04A0', 'FX_CALL_AAPCS64', '0xA03D49D08'):
            self.assertIn(token, text, token)

    def test_llvm_objdump_agrees_on_the_gate_decoding(self):
        self.vendor()
        objdump = LLVM / 'llvm-objdump'
        objcopy = LLVM / 'llvm-objcopy'
        if not objdump.is_file() or not objcopy.is_file():
            self.skipTest('LLVM 19.1.5 missing (local toolchain)')
        import tempfile
        with tempfile.TemporaryDirectory(prefix='sp-af-gate-') as folder:
            raw, elf = Path(folder) / 'gate.bin', Path(folder) / 'gate.elf'
            spans = json.loads((VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']
            big = next(s for s in spans if int(s['file_offset'], 16) == BIG_SPAN_OFFSET)
            raw.write_bytes(bytes.fromhex(big['bytes'])[GATE_SPAN_OFFSET:GATE_SPAN_OFFSET + (GATE_END - GATE_VA)])
            subprocess.run([str(objcopy), '-I', 'binary', '-O', 'elf64-littleaarch64', '--rename-section',
                            '.data=.text,alloc,load,readonly,code', str(raw), str(elf)], check=True, capture_output=True, timeout=30)
            out = subprocess.run([str(objdump), '-d', '--triple=aarch64', '--print-imm-hex', '--no-show-raw-insn',
                                  '--adjust-vma=' + hex(GATE_VA), str(elf)], check=True, capture_output=True, text=True, timeout=30).stdout
        rendered = []
        for line in out.splitlines():
            match = re.match(r'\s*([0-9a-f]+):\s+(.*?)\s*(?://.*)?$', line)
            if match:
                operand = re.sub(r'\s*<[^>]*>', '', match.group(2)).replace('#', '')
                parts = operand.split(None, 1)
                rendered.append((int(match.group(1), 16), parts[0], parts[1] if len(parts) > 1 else ''))
        decoded = gate_instructions()
        self.assertEqual([va for va, _, _ in rendered], [va for va, _, _ in decoded])
        parse = lambda mnemonic, operand: (mnemonic, tuple(re.sub(r'\b(0x[0-9a-f]+|[0-9]+)\b', lambda m: str(int(m.group(0), 0)),
                                                                 operand).replace(' ', '').split(',')))
        for (va, left, lo), (_, right, ro) in zip(rendered, decoded):
            # objdump prints immediates as 0x.. and capstone as decimal; compare the parsed values
            self.assertEqual(parse(right, ro), parse(left, lo), hex(va))

    def test_filter_rules(self):
        data = self.data
        photo, video = hexint(data['photo_bits']), hexint(data['video_bits'])
        # the rule text of the data file is evaluated as written: "raw & <bit set>"
        def rule(domain):
            match = re.fullmatch(r'raw & (0x[0-9a-f]+)', data['filter'][domain])
            return int(match.group(1), 16)
        self.assertEqual((rule('photo'), rule('video')), (photo, video))
        filt = lambda raw, bits: raw & 0xFFFFFFFF & bits
        self.assertEqual(filt(0xFFFFFFFF, photo), 0x5FF)
        self.assertEqual(filt(0xFFFFFFFF, video), 0x6F1)
        self.assertEqual((filt(0, photo), filt(0, video)), (0, 0), 'all-zero is a legal value')
        # the domains are filtered independently: garbage in one never touches the other
        self.assertEqual((filt(0xDEADBEEF, photo), filt(0, video)), (0xDEADBEEF & 0x5FF, 0))
        self.assertEqual((filt(0, photo), filt(0xDEADBEEF, video)), (0, 0xDEADBEEF & 0x6F1))
        self.assertEqual(filt(0x1_0000_0100, photo), 0x100, 'the upper half is dropped')
        rules = data['filter']
        self.assertEqual(rules['photo'], 'raw & 0x5ff')
        self.assertEqual(rules['video'], 'raw & 0x6f1')
        self.assertTrue(rules['zero_is_valid'])
        self.assertFalse(rules['publish_sanitize'])
        # Ruling T7-2: every toggle reads the words first and changes only its row's bit on the fresh words
        self.assertEqual(rules['write'], "read before write (Ruling T7-2): each toggle first re-reads the two words through the TABLE binding "
                         "(one FX_BIND_COPY of 8 bytes), applies the row's bit change onto the fresh words, then fx_sdk_call_frame with the "
                         "two new words; the handler ANDs each with its bit set, direct-writes 0xa03d49d08 and 0xa03d49d0c and returns the "
                         "filtered pair; the module reads back once more after an accepted write")
        self.assertEqual(rules['read'], 'TABLE binding 0xa03d49d08 (8 bytes, FX_BIND_READ) through FX_BIND_COPY, then filtered per domain')

    def test_rows_write_both_domains_or_one(self):
        rows = self.data['rows']
        dual = [r for r in rows if r['domains'] == ['photo', 'video']]
        self.assertEqual([hexint(r['bit']) for r in dual], [0x1, 0x10, 0x20, 0x40, 0x80, 0x400])
        self.assertEqual([hexint(r['bit']) for r in rows if r['domains'] == ['photo']], [0x2, 0x4, 0x8, 0x100])
        self.assertEqual([hexint(r['bit']) for r in rows if r['domains'] == ['video']], [0x200])
        self.assertEqual(self.data['row_rule'], 'on when the bit is set in any covered domain; a toggle sets or clears every covered domain bit in one write')
        self.assertIsNone(self.data['master_switch'])

    def test_write_and_read_paths_match_the_arena_contract(self):
        arena = json.loads(ARENA.read_text(encoding='utf-8'))
        write, read = arena['calling_convention']['write'], arena['calling_convention']['read']
        paths = self.data['paths']
        self.assertEqual(hexint(paths['write']['address']), hexint(write['binding']['address']))
        self.assertEqual(paths['write']['address'], '0x409b04a0')
        self.assertEqual(hexint(paths['write']['address']), 0x409B0000 + 0x4A0)
        self.assertEqual((write['binding']['kind'], write['binding']['abi']), ('FX_BIND_FUNCTION (1)', 'FX_CALL_AAPCS64 (5)'))
        self.assertEqual((paths['write']['kind'], paths['write']['abi'], paths['write']['bytes'], paths['write']['flags']),
                         ('FX_BIND_FUNCTION', 'FX_CALL_AAPCS64', 0, 0))
        self.assertEqual((paths['write']['frame']['abi'], paths['write']['frame']['bytes'], paths['write']['frame']['integer']),
                         (write['frame']['abi'], write['frame']['bytes'], ['photo word', 'video word']))
        self.assertEqual(hexint(paths['read']['address']), hexint(read['binding']['address']))
        self.assertEqual((paths['read']['kind'], paths['read']['abi'], paths['read']['bytes'], paths['read']['flags']),
                         ('FX_BIND_TABLE', 'FX_CALL_BYTES', 8, 'FX_BIND_READ'))
        # the read is one FX_S_PLATFORM request whose op is FX_BIND_COPY: arg[2] the offset, arg[3] the count
        # (src/platform.c binding() dispatches on arg[0]; a TABLE binding under FX_BIND_CALL gets FX_CAPABILITY)
        call = paths['read']['call']
        self.assertEqual((call['operation'], call['op'], call['offset'], call['count']), ('FX_S_PLATFORM', 'FX_BIND_COPY', 0, 8))
        self.assertEqual(call['offset'] + call['count'], hexint(paths['read']['bytes']))
        self.assertEqual((platform_enum('FX_S_PLATFORM'), platform_enum('FX_BIND_COPY'), platform_enum('FX_BIND_CALL')),
                         (22, 4, 3))
        self.assertEqual((platform_enum('FX_BIND_TABLE'), platform_enum('FX_CALL_BYTES'), platform_enum('FX_BIND_READ'),
                          platform_enum('FX_BIND_FUNCTION'), platform_enum('FX_CALL_AAPCS64')), (2, 2, 1, 1, 5))
        self.assertEqual(paths['read']['name'], 'sp_af.mask')
        self.assertEqual(paths['write']['name'], 'sp_af.write')
        # the write is preceded by the same read as the page-open path (Ruling T7-2)
        prelude = paths['write']['prelude']
        self.assertEqual({k: prelude[k] for k in ('operation', 'op', 'offset', 'count')},
                         {k: call[k] for k in ('operation', 'op', 'offset', 'count')})
        self.assertEqual(paths['handler_offset'], '0x4a0')
        self.assertEqual(paths['entry_offset'], '0x3e0')
        self.assertEqual((hexint(arena['write_handler']['offset']), hexint(arena['write_handler']['slot_address'])),
                         (0x4A0, 0x409B04A0), 'the handler the frontend binds is the one sp-af-arena.json pins')

    def test_data_file_carries_no_vendor_bytes(self):
        if not VENDOR.is_dir():
            self.skipTest('vendor snapshot missing (local inputs)')
        spans = b''.join(bytes.fromhex(s['bytes']) for s in json.loads(
            (VENDOR / 'data/af0447-spans-lite.json').read_text(encoding='utf-8'))['spans']).hex()
        arena = (VENDOR / 'data/arena_v35.bin').read_bytes().hex()
        for where, value in leaves(self.data):
            if not isinstance(value, str) or where.endswith('sha256'):
                continue
            digits = re.sub(r'^0[xX]', '', value)
            if re.fullmatch(r'[0-9a-fA-F]+', digits) and len(digits) % 2 == 0:
                self.assertLessEqual(len(digits) // 2, 8, f'sp-af-persist.json{where} carries more than 8 bytes')
            if len(digits) >= 16:
                self.assertNotIn(digits.lower(), spans, f'sp-af-persist.json{where} copies span bytes')
                self.assertNotIn(digits.lower(), arena, f'sp-af-persist.json{where} copies arena bytes')

    def test_evidence_points_into_the_document(self):
        text = DOC.read_text(encoding='utf-8')
        headings = {line.lstrip('#').strip() for line in text.splitlines() if line.startswith('#')}
        checked = 0
        for node in [self.data, *self.data['rows'], *self.data['gate_modes']]:
            evidence = node.get('evidence') if isinstance(node, dict) else None
            if isinstance(evidence, dict):
                self.assertEqual(evidence['doc'], 'docs/plugins/sp_af-addresses.md')
                self.assertIn(evidence['section'], headings, f'section heading missing: {evidence["section"]}')
                checked += 1
        self.assertGreaterEqual(checked, 1)


if __name__ == '__main__':
    unittest.main()
