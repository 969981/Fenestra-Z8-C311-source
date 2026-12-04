"""Build the independent Z8 C3.11 SP single-point AF WLM native component for the cold-retry3 foundation.

The capsule is assembled from the sp_af data files plus the vendor bytes:
one IMAGE record covers the slot 0x409B0000 from +0 to +0x2110 (the relocated
arena, the component entry, the write handler, the extracted engine gate and
its literal pool), and 17 INSTRUCTION HOOKs carry the stock-side patches.
Without --frontend the build stops at the native component (native/sp_af.wnc)
and the composed plan (sp_af.fnc); with --frontend it also packs the WLM v4
bundle sp_af.wlm.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

from wlm_bundle import decode_bundle, encode_bundle
from wlm_native import compose_components, encode_component
from z8_native_arena import ARENA_BEGIN, ARENA_END, BASE, arena_profile
from z8_native_capsule import (EXEC, HOOK, IMAGE, INSTRUCTION, V051_ARENA_PERMISSIONS, Patch, branch_target,
                               branch_word, decode, encode, sha)
from z8_native_profile import STOCK_SHA256
from z8_wlm_v051_validation import (CORE_ID, FOUNDATION_SHA, PEER_ARENA, budget, foundation_gate, image_bytes,
                                    validate_record)

ROOT = Path(__file__).resolve().parents[1]
MODULE = 'sp_af'
VERSION = 1
SELECTOR = 1 << 7
RANK = 97
SLOT = 0x409B0000
LIMIT = SLOT + 0x10000
COMPONENT_ENTRY_OFFSET = 0x3E0
TARGET = bytes.fromhex(STOCK_SHA256)
PAGE = 4096
DATA = ROOT / 'host/data'
INPUTS = (('patches', DATA / 'sp-af-patches.json', 'fenestra.sp-af-patches/v1'),
          ('extracted', DATA / 'sp-af-extracted.json', 'fenestra.sp-af-extracted/v1'),
          ('slotmap', DATA / 'sp-af-slotmap.json', 'fenestra.sp-af-slotmap/v1'),
          ('arena', DATA / 'sp-af-arena.json', 'fenestra.sp-af-arena/v1'))
LOCK = ROOT / 'vendor/SP-z8-spd-v36lite.lock.json'
# The selection bits and fixed slots of the family components, as host/build_wlm_native_components.py
# declares them (BITS, SLOTS and the v0.5.1 SELECTORS of the published WLM set).
BITS = {'framing': 1, 'prores': 2, 'h265': 4, 'log_colour': 8, 'photo_tools': 16}
SHARED_SELECTORS = {'shared.locale': 2, 'shared.menu': 31, 'shared.quality': 6}
SLOTS = {'shared.movie': 0x408d0000, 'prores': 0x408e0000, 'h265': 0x408f0000,
         'log_colour': 0x40900000, 'framing': 0x40910000, 'photo_tools': 0x40920000, 'shared.locale': 0x40930000}
# The peer builders' selector constants, read from their sources: importing them
# pulls in the local vendor toolkits.
PEER_SELECTORS = {'card_wav': 'build_z8_card_wav.py', 'portrait_video': 'build_z8_portrait_video.py',
                  'jpeg_lut': 'build_z8_jpeg_lut.py', 'lut_preview': 'build_z8_lut_preview.py'}
TOOLCHAIN = ROOT.parent.parent / 'tools'
DEFAULT_LLVM = TOOLCHAIN / 'LLVM-19.1.5-Linux-X64/bin'
LLVM_LIBS = TOOLCHAIN / 'llvm-libs/usr/lib/x86_64-linux-gnu'  # ld.lld 19.1.5 of the official package needs libxml2
SCHEMA = 'fenestra.sp-af-build/v1'


def hexint(value):
    return int(value, 16) if isinstance(value, str) else value


def word(data, at):
    return int.from_bytes(data[at:at + 4], 'little')


def adr_target(va, w):
    """Absolute target of an ADR word at va, else None."""
    if w & 0x1F000000 != 0x10000000:
        return None
    offset = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
    return va + (offset - (1 << 21) if offset & (1 << 20) else offset)


def literal_target(va, w):
    """Absolute literal address of an LDR (literal) word at va, else None."""
    if w & 0x3B000000 != 0x18000000:
        return None
    displacement = (w >> 5) & 0x7FFFF
    return va + (displacement - (1 << 19) if displacement & (1 << 18) else displacement) * 4


def tool(llvm, name):
    """Resolve a tool path under an LLVM bin directory, probing the Windows .exe suffix.

    The suffix is appended to the whole tool name ('ld.lld' probes 'ld.lld.exe',
    the real Windows LLVM file name), never spliced into it.
    """
    path = Path(llvm) / name
    if (Path(llvm) / (name + '.exe')).is_file():
        return Path(llvm) / (name + '.exe')
    return path


def run_tool(llvm, name, *args):
    env = dict(os.environ)
    if LLVM_LIBS.is_dir():
        env['LD_LIBRARY_PATH'] = str(LLVM_LIBS) + (':' + env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    return subprocess.check_output([str(tool(llvm, name)), *map(str, args)], text=True, timeout=60, env=env,
                                   stderr=subprocess.STDOUT)


def declared_selector(filename):
    """The SELECTOR constant of one peer builder: `1 << n`, or a plain integer literal such as 0x400."""
    match = re.search(r'^SELECTOR = (?:1 << (\d+)|(0x[0-9a-fA-F]+|\d+))$',
                      (ROOT / 'host' / filename).read_text(encoding='utf-8'), re.M)
    if match is None:
        raise ValueError('peer builder selector constant missing: ' + filename)
    return 1 << int(match.group(1)) if match.group(1) else int(match.group(2), 0)


def occupied_selectors():
    """Selection bits and masks every other installed component declares."""
    occupied = dict(BITS)
    occupied.update({'shared:' + name: mask for name, mask in SHARED_SELECTORS.items()})
    for name, filename in PEER_SELECTORS.items():
        occupied[name] = declared_selector(filename)
    return occupied


def check_selector():
    selectors = occupied_selectors()
    clashes = sorted(name for name, mask in selectors.items() if mask & SELECTOR)
    if clashes:
        raise ValueError(f'selector {SELECTOR} collides with {", ".join(clashes)}')
    return dict(selectors, **{MODULE: SELECTOR})


def load_inputs():
    data = {}
    for key, path, schema in INPUTS:
        doc = json.loads(path.read_text(encoding='utf-8'))
        if doc.get('schema') != schema:
            raise ValueError(f'{path.name} schema {doc.get("schema")} is not {schema}')
        if hexint(doc['slot']) != SLOT:
            raise ValueError(f'{path.name} names slot {doc["slot"]}, not {SLOT:#x}')
        data[key] = doc
    targets = (data['patches']['target'], data['extracted']['target'])
    if any(t['foundation_main_sha256'] != FOUNDATION_SHA or t['stock_main_sha256'] != STOCK_SHA256 for t in targets):
        raise ValueError('the data files do not target the cold-retry3 foundation and the stock MAIN')
    return data


def load_foundation(foundation_path, stock_path):
    """The exact cold-retry3 MAIN; with a stock MAIN also the admission gate that compares against it."""
    foundation_path = Path(foundation_path)
    stock = None
    if stock_path is not None:
        stock = Path(stock_path).read_bytes()
        foundation = foundation_gate(stock, foundation_path)
    else:
        foundation = foundation_path.read_bytes()
        if sha(foundation) != FOUNDATION_SHA or bytes.fromhex(CORE_ID) not in foundation:
            raise ValueError('exact cold-retry3 foundation MAIN and its embedded build identity are required')
        if any(image_bytes(foundation, ARENA_BEGIN, ARENA_END - ARENA_BEGIN)):
            raise ValueError('cold-retry3 arena is not empty')
    return foundation, stock


def vendor_bytes(vendor, data):
    """arena_v35.bin and the span table, each checked against the data files and the vendor lock.

    Returns (arena bytes, span rows, {vendor file name: sha256})."""
    arena = (vendor / data['arena']['source']['file']).read_bytes()
    source = data['arena']['source']
    if (len(arena), sha(arena)) != (source['bytes'], source['sha256']):
        raise ValueError('vendor arena_v35.bin differs from sp-af-arena.json')
    spans_raw = (vendor / data['extracted']['source']['spans']).read_bytes()
    if sha(spans_raw) != data['extracted']['source']['spans_sha256']:
        raise ValueError('vendor af0447-spans-lite.json differs from sp-af-extracted.json')
    digests = {'arena_v35.bin': sha(arena), 'af0447-spans-lite.json': sha(spans_raw)}
    if LOCK.is_file():
        locked = json.loads(LOCK.read_text(encoding='utf-8'))['files']
        for name, digest in digests.items():
            if locked['data/' + name]['sha256'] != digest:
                raise ValueError('vendor file differs from the lock: ' + name)
    return arena, json.loads(spans_raw.decode('utf-8'))['spans'], digests


def assemble_routines(llvm, work, data):
    """Assemble and link the component entry and the write handler at their slot addresses (sp-af-arena.json)."""
    spec = data['arena']['assembly']
    objects = []
    for source in spec['sources']:
        obj = work / (Path(source).stem + '.o')
        run_tool(llvm, 'clang', '--target=' + spec['target'], '-c', ROOT / source, '-o', obj)
        objects.append(obj)
    elf = work / 'sp_af_entry.elf'
    run_tool(llvm, 'ld.lld', '-m', 'aarch64elf', '--no-dynamic-linker', '-T', ROOT / spec['linker_script'], *objects, '-o', elf)
    if run_tool(llvm, 'llvm-nm', '-u', elf).strip():
        raise ValueError('unresolved sp_af native symbols')
    symbols = {parts[2]: int(parts[0], 16) for line in run_tool(llvm, 'llvm-nm', '-n', elf).splitlines()
               if len(parts := line.split()) == 3}
    pinned = {'sp_af_init': hexint(data['arena']['init']['slot_address']),
              'sp_af_write_handler': hexint(data['arena']['write_handler']['slot_address'])}
    for name, address in pinned.items():
        if symbols.get(name) != address:
            raise ValueError(f'{name} linked at {symbols.get(name)} instead of {address:#x}')
    routines = {}
    for key, section, name in (('init', '.text.sp_af_init', 'init.bin'),
                               ('write_handler', '.text.sp_af_write_handler', 'write_handler.bin')):
        out = work / name
        run_tool(llvm, 'llvm-objcopy', '-O', 'binary', '--only-section=' + section, elf, out)
        routines[key] = out.read_bytes()
        if len(routines[key]) != data['arena'][key]['size']:
            raise ValueError(f'{key} unit is {len(routines[key])} bytes, the data file pins {data["arena"][key]["size"]}')
    return routines


def slot_image(data, arena, spans, routines):
    """The bytes of the slot IMAGE record: arena blob, entry area, extracted gate, literals."""
    slotmap, extracted, relocation = data['slotmap'], data['extracted'], data['arena']
    ordered = sorted(((r['name'], hexint(r['offset']), hexint(r['offset']) + r['size']) for r in slotmap['regions']),
                     key=lambda r: r[1])
    for (first, b1, e1), (second, b2, e2) in zip(ordered, ordered[1:]):
        if e1 > b2:
            raise ValueError(f'slotmap regions {first} and {second} overlap')
    end = max(e for _, _, e in ordered)
    rule = slotmap['image']
    if (rule['records'], hexint(rule['begin']), hexint(rule['end']), rule['bytes'], rule['flag']) != (1, 0, end, end, 'EXEC'):
        raise ValueError('slotmap image rule does not describe one EXEC record through the last region')
    image = bytearray(end)

    def place(offset, raw, what):
        if offset % 4 or offset < 0 or offset + len(raw) > end:
            raise ValueError(f'{what} at +{offset:#x}+{len(raw):#x} leaves the slot IMAGE')
        if any(image[offset:offset + len(raw)]):
            raise ValueError(f'{what} overlaps an earlier placement at +{offset:#x}')
        image[offset:offset + len(raw)] = raw

    # 1. the arena blob: vendor bytes plus the re-encoded external branches, the 0x3E0..0x500 area replaced
    blob = bytearray(arena)
    for row in relocation['branches']['reencode']:
        at, linked = hexint(row['offset']), row['kind'] == 'bl'
        if word(blob, at) != int(row['old_word'], 16):
            raise ValueError(f'arena preimage differs at +{at:#x}')
        if hexint(row['sp_target']) != hexint(row['target']):
            raise ValueError(f'external branch at +{at:#x} changes its stock target')
        new = branch_word(SLOT + at, hexint(row['target']), linked=linked)
        if new != int(row['new_word'], 16).to_bytes(4, 'little') or branch_target(SLOT + at, word(new, 0)) != hexint(row['target']):
            raise ValueError(f're-encoding at +{at:#x} differs from the data file')
        blob[at:at + 4] = new
    init, handler = routines['init'], routines['write_handler']
    init_at, handler_at = hexint(relocation['init']['offset']), hexint(relocation['write_handler']['offset'])
    area_begin, area_end = hexint(relocation['area']['begin']), hexint(relocation['area']['end'])
    if not (area_begin == init_at and init_at + relocation['init']['reserved'] == handler_at
            and handler_at + len(handler) <= area_end and area_begin + len(init) <= handler_at):
        raise ValueError('the entry area layout of sp-af-arena.json is inconsistent')
    fill = int(relocation['area']['fill_word'], 16).to_bytes(4, 'little')
    area = (init + fill * ((handler_at - init_at - len(init)) // 4) + handler
            + fill * ((area_end - handler_at - len(handler)) // 4))
    blob[area_begin:area_end] = area
    place(0, bytes(blob), 'arena blob')
    # 2. the extracted gate: span bytes with every external branch re-encoded for the slot position
    big = next(s for s in spans if int(s['file_offset'], 16) == hexint(extracted['source']['big_span']['file_offset']))
    raw = bytes.fromhex(big['bytes'])
    if (len(raw), int(big['va'], 16)) != (hexint(extracted['source']['big_span']['length']), hexint(extracted['source']['big_span']['va'])):
        raise ValueError('big span differs from sp-af-extracted.json')
    for segment in extracted['segments']:
        begin, length = hexint(segment['span_offset']), hexint(segment['length'])
        code = bytearray(raw[begin:begin + length])
        slot_at = hexint(segment['slot_offset'])
        if slot_at % hexint(slotmap['rules']['alignment']) or int(big['va'], 16) + begin != hexint(segment['va']):
            raise ValueError(f'segment {segment["name"]} is misplaced')
        for ref in segment['external_references']:
            at = hexint(ref['at'])
            if ref['kind'] != 'B' or ref['action'] != 'reencode' or hexint(ref['target']) != hexint(ref['sp_target']):
                raise ValueError(f'unsupported external reference at +{at:#x} of {segment["name"]}')
            if branch_target(hexint(segment['va']) + at, word(code, at)) != hexint(ref['sp_target']):
                raise ValueError(f'external reference preimage differs at +{at:#x} of {segment["name"]}')
            code[at:at + 4] = branch_word(SLOT + slot_at + at, hexint(ref['target']))
        place(slot_at, bytes(code), segment['name'])
    # 3. the literal pool; each literal must sit where its consumer's LDR (literal) reads
    for literal in extracted['literals']:
        if literal['size'] != 8:
            raise ValueError('literal width other than 8 bytes is not supported')
        place(hexint(literal['slot_offset']), hexint(literal['value']).to_bytes(8, 'little'), literal['name'])
        segment = next(s for s in extracted['segments'] if s['name'] == literal['consumer']['segment'])
        ldr_at = hexint(segment['slot_offset']) + hexint(literal['consumer']['at'])
        if literal_target(SLOT + ldr_at, word(image, ldr_at)) != SLOT + hexint(literal['slot_offset']):
            raise ValueError(f'{literal["name"]} is not where its consumer reads')
    return bytes(image)


def check_stage_contract(image, data):
    """Mirror fx_pack_registry_stage and stage_exports on the sealed IMAGE record.

    The exports table is written by the entry code at runtime; the builder only
    knows the addresses sp-af-arena.json pins, and checks each of them against
    the IMAGE the loader seals, exactly as code_pointer and data_pointer do.
    """
    exports = data['arena']['init']['abi']['exports']
    entry = SLOT + hexint(data['slotmap']['rules']['component_entry_offset'])
    if entry != SLOT + COMPONENT_ENTRY_OFFSET or entry != hexint(data['arena']['init']['slot_address']):
        raise ValueError('component entry offset differs between the slotmap and the arena data')
    if (exports['abi'], exports['bytes'], exports['provider_count'], exports['symbol_count'],
            exports['providers'], exports['symbols']) != (1, 56, 0, 0, 0, 0):
        raise ValueError('the entry exports table is not the empty 56-byte ABI 1 table')

    def code(address, span=4):
        return not address % 4 and SLOT <= address and address + span <= SLOT + len(image)

    if not code(entry):
        raise ValueError('component entry is not inside the EXEC IMAGE')
    for name in ('event', 'pending'):
        if not code(hexint(exports[name])):
            raise ValueError(f'exports.{name} is not code inside the EXEC IMAGE')
    context = hexint(exports['context'])
    if not SLOT <= context < SLOT + len(image):
        raise ValueError('exports.context is not readable inside the EXEC IMAGE')
    if image[context - SLOT:context - SLOT + 4] != bytes(4):
        raise ValueError('the exports context word is not zero')
    # the entry unit's ADR words resolve to exactly the exported callbacks and the context word
    init = image[hexint(data['arena']['init']['offset']):][:data['arena']['init']['size']]
    targets = sorted(target for at in range(0, len(init) - 3, 4)
                     if (target := adr_target(entry + at, word(init, at))) is not None)
    if targets != sorted(hexint(exports[name]) for name in ('event', 'pending', 'context')):
        raise ValueError('the entry unit does not address the exported callbacks')
    return dict(entry=hex(entry), event=exports['event'], pending=exports['pending'], context=exports['context'])


def image_record(image, data, foundation):
    """The one EXEC IMAGE record; its target must be zero in the foundation."""
    slotmap = data['slotmap']
    end = hexint(slotmap['image']['end'])
    if len(image) != end or end > LIMIT - SLOT or slotmap['image_flag'] != 'EXEC':
        raise ValueError('slotmap image rule differs from the assembled IMAGE')
    pages = {hexint(p['page']): p['flag'] for p in slotmap['pages']}
    covered = list(range(SLOT, SLOT + end, PAGE))
    if [pages.get(page) for page in covered] != ['EXEC'] * len(covered) or set(pages) != set(covered):
        raise ValueError('slotmap page flags do not cover exactly the IMAGE with EXEC')
    if any(image_bytes(foundation, SLOT, end)):
        raise ValueError('native slot not empty in the foundation')
    return Patch(IMAGE, EXEC, SLOT, bytes(end), image), len(covered)


def hook_patches(data, foundation, stock):
    """The stock-side INSTRUCTION hooks, each with its preimage checked against the foundation."""
    def instruction(row):
        va = hexint(row['va'])
        old, new = bytes.fromhex(row['old_hex']), bytes.fromhex(row['new_hex'])
        if (row['width'], len(old), len(new), va % 4, hexint(row['file_offset']) == va - BASE) != (4, 4, 4, 0, True):
            raise ValueError(f'{row["name"]} is not one aligned 4-byte instruction')
        if image_bytes(foundation, va, 4) != old:
            raise ValueError(f'cold-retry3 preimage differs at {va:#x} ({row["name"]})')
        if stock is not None and stock[va - BASE:va - BASE + 4] != old:
            raise ValueError(f'stock MAIN preimage differs at {va:#x} ({row["name"]})')
        if 'target' in row and (branch_target(va, int.from_bytes(new, 'little')) != hexint(row['target'])
                                or not SLOT <= hexint(row['target']) < LIMIT):
            raise ValueError(f'{row["name"]} does not branch into the slot')
        return Patch(HOOK, INSTRUCTION, va, old, new)

    extracted = data['extracted']
    rows = [*data['patches']['patches'], extracted['gate_patch']]
    if extracted['jump_table']['records']:
        raise ValueError('jump-table POINTER records are not empty; this builder does not encode them')
    for site in extracted['call_sites']:
        if site['disposition'] not in ('stock_equivalent_no_hook', 'not_code_data_word'):
            raise ValueError(f'call site {site["va"]} needs a hook this builder does not encode')
    for row in extracted['dispositions']:
        if row['decision'] != 'drop':
            raise ValueError(f'span {row["span_file_offset"]} is {row["decision"]}, this builder only drops it')
    return sorted((instruction(row) for row in rows), key=lambda p: p.address), [row['name'] for row in rows]


def foreign_windows(recipe):
    """Destinations another installed component owns: family slots, v0.5.1 arena pages, peer slot reservations,
    and the windows of an optional family recipe catalog (all-owners-recipe.json)."""
    windows = [(begin, begin + 0x10000, name) for name, begin in SLOTS.items()]
    windows += [(begin, end, 'v0.5.1 arena') for begin, end in V051_ARENA_PERMISSIONS]
    recipe_row = None
    if recipe is not None:
        raw = Path(recipe).read_bytes()
        rows = json.loads(raw.decode('utf-8'))['windows']
        recipe_row = dict(file=Path(recipe).resolve().relative_to(ROOT).as_posix(), sha256=sha(raw), windows=len(rows))
        windows += [(hexint(w['address']), hexint(w['address']) + w['bytes'], w['owner']) for w in rows]
    windows += [(begin, end, name) for begin, end, name in PEER_ARENA if name != MODULE]
    return windows, recipe_row


def check_overlaps(patches, windows):
    """No record destination, and no byte of the whole slot, may touch a foreign window."""
    spans = [(f'record at {p.address:#x}', p.address, p.address + len(p.new)) for p in patches]
    spans.append(('slot', SLOT, LIMIT))
    for label, begin, end in spans:
        for a, b, owner in windows:
            if a < end and begin < b:
                raise ValueError(f'sp_af {label} overlaps the {owner} window {a:#x}-{b:#x}')


def load_frontend(path):
    """A v2/v3 service module for sp_af; its sibling module.json, when present, must name the same module."""
    path = Path(path)
    if not path.is_file():
        raise ValueError(f'frontend module missing: {path}')
    front = path.read_bytes()
    sibling = path.parent / 'module.json'
    if sibling.is_file():
        row = next((r for r in json.loads(sibling.read_text(encoding='utf-8')).get('modules', [])
                    if r.get('file') == path.name), None)
        if row is None or row.get('id') != MODULE:
            raise ValueError(f'frontend module id differs: {row and row.get("id")} is not {MODULE}')
        if (row.get('sha256'), row.get('bytes')) != (sha(front), len(front)):
            raise ValueError('frontend differs from its module.json')
    return front


def peer_coverage(patches):
    """Merged record coverage in the [[begin, end], ...] shape."""
    runs = []
    for begin, end in sorted((p.address, p.address + len(p.new)) for p in patches):
        if runs and begin <= runs[-1][1]:
            runs[-1][1] = max(runs[-1][1], end)
        else:
            runs.append([begin, end])
    return [[hex(a), hex(b)] for a, b in runs]


def build(foundation_path, vendor, output, llvm, *, stock_path=None, frontend=None, recipe=None):
    """Assemble, validate and encode the sp_af native component (and bundle); return the manifest."""
    vendor, output, llvm = Path(vendor), Path(output).resolve(), Path(llvm)
    if not output.is_relative_to(ROOT / 'build'):
        raise ValueError('new output directory under build/ required')
    if output.exists():
        raise FileExistsError('new output directory required: ' + str(output))
    data = load_inputs()
    selectors = check_selector()
    foundation, stock = load_foundation(foundation_path, stock_path)
    arena, spans, vendor_digests = vendor_bytes(vendor, data)
    front = load_frontend(frontend) if frontend is not None else None
    windows, recipe_row = foreign_windows(recipe)
    # Every check above rejects before a file is written; a rejection below removes the output again.
    work = output / 'native'
    work.mkdir(parents=True)
    try:
        routines = assemble_routines(llvm, work, data)
        image = slot_image(data, arena, spans, routines)
        stage = check_stage_contract(image, data)
        record, pages = image_record(image, data, foundation)
        hooks, hook_names = hook_patches(data, foundation, stock)
        patches = sorted([record, *hooks], key=lambda p: (p.kind, p.address))
        for patch in patches:
            validate_record(patch, stock, foundation, candidate=stock is not None)
        check_overlaps(patches, windows)
        required = arena_profile()['requires_id']
        identity = hashlib.sha256(MODULE.encode() + b'\0' + b''.join(
            struct.pack('<IIQI', p.kind, p.flags, p.address, len(p.new)) + p.old + p.new for p in patches)).digest()
        capsule = encode(patches, int.from_bytes(identity[:8], 'little') or 1, required, hexint(stage['entry']))
        decoded = decode(capsule)
        measured = budget(patches, len(capsule))
        component = encode_component(MODULE, VERSION, SELECTOR, RANK, [dict(mask=SELECTOR, value=SELECTOR, capsule=capsule)],
                                     target=TARGET, requires_id=required)
        (work / f'{MODULE}.wnc').write_bytes(component)
        plan, meta = compose_components([component], target=TARGET, requires_id=required)
        if ([(p.kind, p.flags, p.address, p.old, p.new) for p in decode(plan)['patches']]
                != [(p.kind, p.flags, p.address, p.old, p.new) for p in decoded['patches']]
                or (meta['entries'], meta['selection'], meta['components']) != ([hexint(stage['entry'])], SELECTOR, [MODULE])):
            raise ValueError('composed WLM changed the native plan')
        (output / f'{MODULE}.fnc').write_bytes(plan)
        bundle_row = None
        if front is not None:
            bundle = encode_bundle(front, MODULE, [component], TARGET)
            parsed = decode_bundle(bundle, module_id=MODULE, target=TARGET)
            if parsed['frontend'] != front or [c['data'] for c in parsed['components']] != [component]:
                raise ValueError('packaging changed the frontend or the component')
            (output / f'{MODULE}.wlm').write_bytes(bundle)
            bundle_row = dict(file=f'{MODULE}.wlm', bytes=len(bundle), sha256=sha(bundle))
        manifest = dict(
            schema=SCHEMA, module=MODULE, version=VERSION, selector=SELECTOR, rank=RANK,
            slot=hex(SLOT), limit=hex(LIMIT), entry=stage['entry'], stage=stage,
            foundation_sha256=FOUNDATION_SHA, stock_sha256=STOCK_SHA256, requires_id=hex(required),
            inputs={key: dict(file=path.relative_to(ROOT).as_posix(), sha256=sha(path.read_bytes())) for key, path, _ in INPUTS},
            vendor=vendor_digests, recipe=recipe_row, selectors=selectors,
            records=dict(image=1, hook=len(hooks), total=len(decoded['patches'])),
            image=[dict(address=hex(SLOT), bytes=len(image), flag='EXEC', pages=pages, sha256=sha(image))],
            hooks=hook_names, budget=measured,
            native=dict(init_sha256=sha(routines['init']), write_handler_sha256=sha(routines['write_handler'])),
            component=dict(file=f'native/{MODULE}.wnc', bytes=len(component), sha256=sha(component)),
            plan=dict(file=f'{MODULE}.fnc', bytes=len(plan), sha256=sha(plan)),
            wlm=bundle_row,
            frontend=None if front is None else dict(file=Path(frontend).name, bytes=len(front), sha256=sha(front), id=MODULE),
            peer_coverage=peer_coverage(decoded['patches']), physical_qualified=False)
        (output / 'module.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        return manifest
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--foundation', type=Path, required=True, help='cold-retry3 foundation MAIN')
    parser.add_argument('--vendor', type=Path, default=ROOT / 'vendor/SP-z8-spd-v36lite', help='SP v36-lite snapshot directory')
    parser.add_argument('--out', type=Path, required=True, help='new output directory under build/')
    parser.add_argument('--llvm-bin', type=Path, default=DEFAULT_LLVM,
                        help='directory holding clang, ld.lld, llvm-nm and llvm-objcopy 19.1.5')
    parser.add_argument('--stock', type=Path, help='original Z8 C3.11 MAIN; enables the full cold-retry3 admission gate')
    parser.add_argument('--frontend', type=Path, help='sp_af frontend module (.wlm, v2/v3); packs sp_af.wlm when given')
    parser.add_argument('--recipe', type=Path, help='family all-owners-recipe.json; adds its windows to the overlap check')
    args = parser.parse_args()
    manifest = build(args.foundation, args.vendor, args.out, args.llvm_bin, stock_path=args.stock,
                     frontend=args.frontend, recipe=args.recipe)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
