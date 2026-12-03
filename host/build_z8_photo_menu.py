"""Build the two Z8 C3.11 Photo Shooting Menu WLMs on the pinned foundation."""

import argparse
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from build_sdk_module import main as build_frontend
from build_z8_jpeg_lut import (FOUNDATION, HOOKS as JPEG_HOOKS, JPEG_ARENA, JPEG_RX_EXTENSION, LLVM, audit_simd,
                               build as build_jpeg, compile_audited_unit,
                               verify_jpeg_extension_preimage, verify_jpeg_peers)
from build_z8_lut_preview import branch_link
from verify_z8_post_lut_card import verify_mutation_abi
from wlm_bundle import decode_bundle, encode_bundle, summary
from wlm_native import compose_components, decode_component, encode_component
from z8_native_arena import ARENA_BEGIN, ARENA_END, BASE, STOCK_SHA256, arena_profile, verify_arena
from z8_native_capsule import (DATA, EXEC, HOOK, IMAGE, INSTRUCTION, POINTER, WRITE, Patch, _word_branch,
                               decode, encode, sha)
from z8_ui_profile import get_profile, read_original
from z8_wlm_v051_validation import REVOKED, budget, patch_pages, validate_record


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
STOCK_PATH = ROOT / "inputs/z8-c311-main.bin"
FOUNDATION_PATH = BUILD / "cold-retry-20261107/foundation-3/z8-core.main"
OUTPUT = BUILD / "z8-lut-route2-20261203"
PLAN_A_OUTPUT = BUILD / "z8-lut-plan-a-offline-20261203"
PRESERVED_OUTPUTS = tuple(BUILD / name for name in (
    "z8-lut-fix-20261202", "z8-lut-plan-a-m1-20261203", "z8-lut-plan-a-complete-20261203"))
CUBE = "cube_lut"
CUBE_FRONTEND = ROOT / "modules/lut_preview/module.c"
MENU_SOURCE = ROOT / "nativepacks/z8_photo_menu"
MENU_UNITS = ("photo_entry.S", "photo_journal.c", "photo_catalog.c", "photo_flight.c", "photo_worker.c", "photo_ui.c")
POST_LUT_UNITS = ("post_lut_tap.c", "post_lut_queue.c", "post_lut_codec.c", "post_lut_worker.c",
                  "post_lut_card.c")
POST_LUT_EXTRA = (ROOT / "modules/jpeg_lut/cube.c", ROOT / "src/sha256.c")
CARD_ABI = ROOT / "host/data/card-native-c311-cold-retry3.json"
PHOTO_SOURCE = ROOT / "modules/photo_tools/r10/module.c"
RELEASE = ROOT / "dist/photo-tools-r10-c1-20261120/photo_tools.wlm"
RELEASE_SHA = "aaefcb935612b0aff2a175d19aaca4c08265095add3c8c854917fca9d6eb9b0a"
R10_COMPONENT_SHA = {
    "photo_tools": "070e4d9ed792d4ad80ecfa6b679dddd55b6643f7d0f4a5c617e78c282971235f",
    "shared.locale": "d1d5045db53d6196517e2ac0023a88a85202c963bb54751d03e697df2ea00c78",
    "shared.movie": "bc16488c6710edb20362e26aaca092cc81c4ba77c08206e66a16277d8c29574f",
}
DELIVERED = BUILD / "public-wlm-align-20261110/r10p/assets"
PORTRAIT_SKIN = BUILD / "z8-portrait-skin-flex-r1-20261112/card/FENESTRA/portrait_skin.wlm"
PORTRAIT_SKIN_SHA = "53f4ee6337686a0746eca714b65251a77ca2f503f4e914b0f09e635f2c5812d6"
LEGACY_REAR = BUILD / "z8-photo-live-output-20261119/packaging/rear-lut-cache-fix-20261121/lut_preview.wlm"
LEGACY_REAR_SHA = "ca24a29a8b41e711a66d43eda2838b1746d056a87562fd505f8c8d8c9a6d9a15"
LEGACY_JPEG = BUILD / "z8-lut-phase1-20261121/jpeg-linked/jpeg_lut.wlm"
LEGACY_JPEG_SHA = "ef7b542a671584044dd6ad12ca22f9ef0c8961135de7733c32af1d41cdc8a371"
V051 = ROOT / "dist/z8-wlm-v051-20261124"
NOVEMBER_RELEASE = BUILD / "wlm-roundup-20261128/assets"
V051_CARD_WAV = ROOT / "dist/z8-card-wav-20261107/card/FENESTRA/card_wav.wlm"
V051_PORTRAIT_VIDEO = BUILD / "z8-portrait-video-20261124/r4/portrait_video.wlm"
PROVIDER_ARENAS = {"jpeg_lut": JPEG_ARENA, "lut_preview": (0x40BF0000, 0x40BFF000)}

TARGET = bytes.fromhex(STOCK_SHA256)
REQUIRED = 0x81947C592AF69A37
NAME = "z8.photo.menu"
BURST = 0x010
LUT = 0x400
MASK = BURST | LUT
VALUES = (BURST, LUT, MASK)
ARENA = (0x40B60000, 0x40B80000)
RX, RO, RW, STACK = 0x40B60000, 0x40B6C000, 0x40B70000, 0x40B78000
SEGMENTS = ((RX, RO, 5, EXEC), (RO, RW, 4, 0), (RW, STACK, 6, WRITE), (STACK, ARENA[1], 6, WRITE))
POST_LUT_ARENA = (0x40B85000, 0x40B88000)
POST_LUT_SEGMENT = (*POST_LUT_ARENA, 6, WRITE)
POST_WORKER_ARENA = (0x409DB000, 0x409EC000)
POST_WORKER_SEGMENTS = (
    (0x409DB000, 0x409E3000, 5, EXEC),
    (0x409E3000, 0x409E4000, 4, 0),
    (0x409E4000, 0x409EC000, 6, WRITE),
)
POST_WORKER_METRICS, POST_WORKER_METRIC_BYTES = 0x40B87100, 72
POST_STOCK_BINDINGS = (
    # DCF ranges follow the C3.11 v0.5.1 pre-capture dependency manifest.
    (0x4085A8E0, 0x90, "0adcbb688bdd801bf6a030dcb5dc5bbd0b2fa9941c5106eca80339e4f49a0337"),
    (0x4085AA7C, 0x54, "165afdd1ac1a1aa8515c61311f0ddf11125b7ddabc4545e0d202d941006f7cf4"),
    (0x4085BFE0, 0x40, "bc3f13be4128e3c4a65ccb1828559909d1d73d71282956c8cce5e2644d8db1e3"),
    # Seek64 wrapper and implementation exercised by verify_z8_file_abi.py.
    (0x402DD8E8, 0x6C, "be2748400ff1bcc5dfae8aee9fbba923b20a1815639de3abfde8203d79df66a9"),
    (0x408B82AC, 0xC8, "1178f43e3a6a8f3486170402bb2452458d44eb31cd07d414080dbbebc19cf1f0"),
    (0x40185064, 0x20, "f8acf5fa94c107d95789d6d29d00195ed5946903a774b7e66f02e4410a56419c"),
    (0x401855E0, 0x20, "f59e801c4e81e08c9b9790fd6d7f41a382f730a73a65298df97ed50e4b387ae6"),
    (0x4018543C, 0x20, "bc4c74cc1041725aa859740f2ecf64ba85eab593fd800374a5678370c7b286a6"),
    (0x40187B00, 0x20, "46cf4258b1a7d12b23eee9abece5e61e8c98dfc48fe7286cdbb9e4081ec30355"),
)
POST_LUT_HOOK, POST_LUT_ORIGINAL, POST_LUT_RETURN = 0x406CD75C, 0x406BD954, 0x406CD760
POST_LUT_TRAMPOLINE, POST_LUT_TAIL_BRANCH = RX + 0x350, RX + 0x3C0
POST_LUT_CLOSE = RX + 0x400
POST_LUT_PREIMAGE = bytes.fromhex("7ec0ff97")
POST_LUT_MARKER = 0x528A083F
POST_LUT_TELEMETRY_BYTES = 256
POST_LUT_FIFO_BYTES = 8192
FLIGHT_SYMBOLS = {
    "photo_flight_entry": RX + 0x340, "photo_heartbeat_abi": RX + 0x348,
    "photo_flight_ring": 0x40B73000, "photo_flight_head": 0x40B73800,
    "photo_heartbeat_slots": 0x40B73808, "photo_watchdog_status": 0x40B73908,
}
FLIGHT_END = 0x40B73928

PAGE_ROOT = 0xA028F4CC0
PARENT_PAGE = 0x19
PARENT_POINTER = 0xA028F5670
PARENT_ORIG = 0xA028CC480
PARENT_ORIG_ROWS = 0x43DCF790
PARENT_ORIG_EVENTS = 0x43DCFFA8
PARENT_ROWS = 0x40B6C080
PARENT_EVENTS = 0x40B6C8F0
PARENT_TEMPLATE_EVENT = 0x43E286C0
PARENT_COUNTS = {BURST: 48, LUT: 48, MASK: 49}
PARENT_ACTIVATIONS = {5: 0x286, 6: 0x28B, 9: 0x29F, 11: 0x2AE}
PARENT_NEW = {
    BURST: (0x2DE6, 0x1F40, 0x1F41, 0x5D5, 0x40B6CA80),
    LUT: (0x2DE7, 0x1F42, 0x1F43, 0x5D6, 0x40B6D620),
}
ROW_BYTES = 0x2C
EVENT_BYTES = 0x20
PIXEL_ROW = 45
PIXEL_EVENT = 0x43E27B40
PIXEL_EFFECTIVE = (0xC46, 0xC47, 0xC46, 0, 0x101040, 0xFFFF, 0x2C13, 0x40004,
                   0xFFFFFFFF, 0xFFFFFFFF, 2)
CHILD_TEMPLATE = 0xA028F5800
CHILD_EVENTS_TEMPLATE = 0x43BFF8E8
CHILD_EVENTS = (0x27E, 0x27F, 0x283, 0x284, 0x285, 0x286, 0x28B, 0x29D,
                0x29E, 0x29F, 0x2A0, 0x2AE, 0x281, 0x306, 0x3BB)
BURST_PAGE, LUT_PAGE = 0x5D5, 0x5D6
BURST_STATE, LUT_STATE = 0xA02917CA0, 0xA02917D00
BURST_DESC, LUT_DESC = 0x40B6E200, 0x40B6E260
BURST_VECTOR, LUT_VECTOR = 0x40B6E2C0, 0x40B6E2E8
BURST_LAYOUT, BURST_ROWS, BURST_EVENTS, BURST_EVENT_TABLE = 0x40B6E320, 0x40B6E430, 0x40B6E488, 0x40B6E498
LUT_LAYOUT, LUT_ROWS, LUT_EVENTS, LUT_EVENT_TABLE = 0x40B6E680, 0x40B6E85C, 0x40B6EC80, 0x40B6ED40
LUT_ROW_COUNT = 24
TEXT_HOOKS = ((0x4032B5DC, "d50a0094", "c9d22094"), (0x4032B72C, "810a0094", "75d22094"))
OPEN_HOOK = (0x402DD4F8, "f60f1df8", "c20a2214")
BURST_POWER_HOOKS = ((0x40D67338, RX + 0x240), (0x40D6732C, RX + 0x2C0))
BURST_POWER_LOAD = bytes.fromhex('610240b9')
APPROVED_BSS = {(0xA02F2AB80, POINTER, "d0961d4300000000", "0000b24000000000")}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def audit_chinese_glyphs(stock, source):
    """Check every character against Nikon's stock language-8 menu strings."""
    language = 8
    profile = get_profile()['text']
    count = profile['base']
    require(count == 3136, 'stock language-8 corpus count differs')

    table, = unpack('Q', stock, profile['table_directory_file'] + 8 * language)
    pool, following = unpack('2Q', stock, profile['blob_directory_file'] + 8 * language)
    offsets = unpack(f'{count + 1}I', read_original(stock, table, 4 * (count + 1)))
    require(offsets[0] == 0 and offsets[-1] == following - pool and
            all(a <= b and not (a | b) & 1 for a, b in zip(offsets, offsets[1:])),
            'stock language-8 text table differs')
    blob = read_original(stock, pool, offsets[-1])
    corpus = set().union(*(blob[a:b].decode('utf-16-le') for a, b in zip(offsets, offsets[1:])))

    code = re.sub(r'^\s*#.*$', '', source, flags=re.MULTILINE)
    literal = r'("(?:[^"\\\n]|\\.)*")'
    pairs = re.findall(r'\bLABEL\(\s*' + literal + r'\s*,\s*' + literal + r'\s*\)', code)
    require(len(pairs) == len(re.findall(r'\bLABEL\s*\(', code)) and len(pairs) >= 11,
            'Chinese glyph audit requires literal labels and status strings')
    used = {char for _, chinese in pairs for char in json.loads(chinese)} | set(' 0123456789%')
    # Audit standalone UTF-16 literals too, including literals containing only ASCII.
    used.update(char for quoted in re.findall(r'\bu' + literal, code) for char in json.loads(quoted))
    # Catch newly added non-ASCII literals outside the localized label table.
    used.update(char for quoted in re.findall(literal, code) for char in quoted if ord(char) > 127)
    missing = sorted(used - corpus)
    require(not missing, 'stock language-8 corpus missing ' + ', '.join(f'{ch} U+{ord(ch):04X}' for ch in missing))
    non_ascii = {char for char in used if ord(char) > 127}
    return dict(language=language, stock_strings=count, stock_corpus_sha256=sha(blob),
                label_count=len(pairs), distinct_non_ascii=len(non_ascii),
                characters=''.join(sorted(used)), coverage_percent=100, missing=missing)


def verify_text_shim(rx, lookup=None):
    start = RX + 0x100
    mov, sub, cmp_, in_range, tail = unpack('5I', rx, 0x100)
    require((mov, sub, cmp_) == (0x5283E809, 0x4B090029, 0x71002D3F) and
            in_range & 0xFF00001F == 0x54000003 and tail & 0xFC000000 == 0x14000000,
            'text shim must intercept exactly 0x1f40..0x1f4a')

    def signed_branch(word, mask):
        sign = (mask + 1) >> 1
        immediate = word & mask
        return ((immediate ^ sign) - sign) * 4

    local = start + 12 + signed_branch(in_range >> 5, 0x7FFFF)
    require(RX <= local < RX + len(rx) and (lookup is None or local == lookup) and
            start + 16 + signed_branch(tail, 0x3FFFFFF) == 0x4032E130,
            'text shim must tail-branch unused IDs directly to stock')


def checked_file(path, expected):
    data = path.read_bytes()
    require(sha(data) == expected, f"pinned input SHA-256 differs for {path}")
    return data


def unpack(fmt, data, offset=0):
    return struct.unpack_from("<" + fmt, data, offset)


def projected(main, patches, address, size):
    data = bytearray(read_original(main, address, size))
    for patch in patches:
        first = max(address, patch.address)
        last = min(address + size, patch.address + len(patch.new))
        if first < last:
            begin = first - patch.address
            data[first-address:last-address] = patch.new[begin:begin+last-first]
    return bytes(data)


def bundle_at(path, expected=None):
    data = checked_file(path, expected) if expected else path.read_bytes()
    return decode_bundle(data, module_id=path.stem, target=TARGET)


def bundle_components(bundle):
    return [row["data"] for row in bundle["components"]]


def released_photo():
    result = bundle_at(RELEASE, RELEASE_SHA)
    require({row["id"]: row["sha256"] for row in result["components"]} == R10_COMPONENT_SHA,
            "r10-c1 release native components differ")
    return result


def peer_bundles():
    companions = {}
    for line in (DELIVERED / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        expected, name = line.split()
        path = DELIVERED / name
        companions[path.stem] = bundle_at(path, expected)
    companions["portrait_skin"] = bundle_at(PORTRAIT_SKIN, PORTRAIT_SKIN_SHA)
    require(set(companions) == {"card_wav", "framing", "h265", "log_colour", "photo_tools",
                                "portrait_skin", "portrait_video", "prores"}, "companion set differs")
    return companions


def exact_card_sets():
    v051 = json.loads((V051 / "MANIFEST.json").read_bytes())
    release = json.loads((NOVEMBER_RELEASE / "MANIFEST.json").read_bytes())
    require((release["stock_main_sha256"], release["foundation_main_sha256"], release["requires_id"])
            == (STOCK_SHA256, FOUNDATION, hex(REQUIRED))
            and (v051["core"]["stock_main_sha256"], v051["core"]["foundation_main_sha256"],
                 v051["core"]["requires_id"]) == (STOCK_SHA256, FOUNDATION, hex(REQUIRED)),
            "card set foundation identity differs")
    v051_modules = [bundle_at(V051 / row["tool_file"], row["sha256"]) for row in v051["plugins"]]
    release_modules = [bundle_at(NOVEMBER_RELEASE / Path(row["file"]).name, row["sha256"])
                       for row in release["plugins"]]
    expected = {"card_wav", "cube_lut", "framing", "h265", "log_colour", "photo_tools", "portrait_video", "prores"}
    v051_modules.extend((bundle_at(V051_CARD_WAV), bundle_at(V051_PORTRAIT_VIDEO)))
    require({row["module_id"] for row in v051_modules} == expected - {CUBE} and len(v051_modules) == 7
            and {row["module_id"] for row in release_modules} == expected and len(release_modules) == 8,
            "exact card set package lists differ")
    return v051_modules, release_modules


def preimages(stock, foundation, *, plan_a=False):
    """Check exact loader and UI ingress before compiling a patch."""
    require(arena_profile()["requires_id"] == REQUIRED, "foundation native dependency differs")
    verify_arena(stock)
    require(sha(foundation) == FOUNDATION, "exact cold-retry3 foundation MAIN required")
    require(not any(foundation[RX-BASE:0x40BD0000-BASE]), "foundation menu reservation is occupied")
    verify_jpeg_extension_preimage(stock, foundation)
    card = json.loads(CARD_ABI.read_bytes())["functions"]
    card_checks = ("open", "close", "read", "write", "rename", "allocate", "release", "cache", "opendir", "closedir")
    for name in card_checks:
        require(read_original(foundation, card[name]["address"], 32).hex() == card[name]["hex32"],
                f"native card {name} preimage differs")
    checks = [
        (PARENT_POINTER, bytes.fromhex("80c48c020a000000")),
        (BURST_STATE, bytes(96)), (LUT_STATE, bytes(96)),
        *((site, bytes.fromhex(old)) for site, old, _ in (*TEXT_HOOKS, OPEN_HOOK)),
        *((site, BURST_POWER_LOAD) for site, _ in BURST_POWER_HOOKS),
    ]
    if plan_a:
        for begin, end in (POST_LUT_ARENA, POST_WORKER_ARENA):
            require(ARENA_BEGIN <= begin < end <= ARENA_END and
                    stock[begin-BASE:end-BASE] == foundation[begin-BASE:end-BASE] == bytes(end - begin),
                    "Plan A reservation is outside the loader's empty arena")
        verify_mutation_abi(stock, foundation)
        for address, size, digest in POST_STOCK_BINDINGS:
            raw = read_original(stock, address, size)
            require(sha(raw) == digest and raw == read_original(foundation, address, size),
                    f"Plan A worker stock ABI preimage differs at {address:#x}")
        require(POST_LUT_HOOK - BASE == 0x56D75C and POST_LUT_HOOK + 4 == POST_LUT_RETURN
                and branch_link(POST_LUT_HOOK, POST_LUT_ORIGINAL) == POST_LUT_PREIMAGE,
                "Plan A stock BL target differs")
        checks.append((POST_LUT_HOOK, POST_LUT_PREIMAGE))
    for address, old in checks:
        require(read_original(stock, address, len(old)) == read_original(foundation, address, len(old)) == old,
                f"menu hook preimage differs at {address:#x}")
    descriptor = read_original(stock, PARENT_ORIG, 80)
    require(sha(descriptor) == "95b4499df9384a1ccaa34b3ef91a570450cd4400251d002d8acbc80ecda1cf65"
            and descriptor == read_original(foundation, PARENT_ORIG, 80), "stock photo descriptor changed")
    require(unpack("I", descriptor)[0] == 0x80001003
            and unpack("3QH", descriptor, 8) == (0x43DCF680, PARENT_ORIG_ROWS, PARENT_ORIG_EVENTS, 47),
            "stock photo descriptor format changed")
    require(read_original(stock, 0x401CDF9C, 4) == bytes(4)
            and read_original(foundation, 0x401CDF9C, 4).hex() == "20013fd6",
            "scoped startup-file open caller differs")
    require(read_original(stock, 0x4032E130, 4).hex() == "098995d2"
            and read_original(foundation, 0x4032E130, 4).hex() == "949dfa17",
            "static text tail call target differs")
    for page, address in ((BURST_PAGE, BURST_STATE), (LUT_PAGE, LUT_STATE)):
        require(PAGE_ROOT + page * 96 == address, "group-2 page slot mapping differs")
    return dict(parent_descriptor_sha256=sha(descriptor), startup_open_lr="0x401cdfa0",
                reference_original_arena_zero=True, reference_foundation_arena_zero=True,
                post_worker_card_wrappers=list(card_checks),
                post_worker_stock_bindings=[dict(address=hex(a), bytes=n, sha256=s)
                                            for a, n, s in POST_STOCK_BINDINGS] if plan_a else [],
                hooks=[dict(address=hex(address), bytes=len(old), preimage=old.hex()) for address, old in checks])


def parent_tables(foundation, released_patches, selection, *, v051=False):
    photo = bool(selection & BURST)
    patch_view = released_patches if photo else ()
    first_rows = projected(foundation, patch_view, PARENT_ORIG_ROWS, 47 * ROW_BYTES)
    first_pointers = projected(foundation, patch_view, PARENT_ORIG_EVENTS, 47 * 8)
    stock_rows = read_original(foundation, PARENT_ORIG_ROWS, 47 * ROW_BYTES)
    stock_pointers = read_original(foundation, PARENT_ORIG_EVENTS, 47 * 8)
    pi = PIXEL_ROW * ROW_BYTES
    expected_rows = (stock_rows[:pi] + struct.pack("<11I", *PIXEL_EFFECTIVE) + stock_rows[pi + ROW_BYTES:]
                     if photo else stock_rows)
    require(first_rows == expected_rows and first_pointers == stock_pointers, "effective parent rows or pointers differ")
    require(unpack("Q", first_pointers, PIXEL_ROW * 8)[0] == PIXEL_EVENT, "Pixel Shift row event pointer differs")
    if photo:
        from z8_photo_tools_profile import V051_SYMBOLS

        action = V051_SYMBOLS["psm_menu_action"] if v051 else 0x40990000
        available = V051_SYMBOLS["psm_menu_available"] if v051 else 0x40992240
        for index, event in PARENT_ACTIVATIONS.items():
            on_card = projected(foundation, patch_view, PIXEL_EVENT + index * EVENT_BYTES, EVENT_BYTES)
            require(unpack("4Q", on_card) == (event, action, available, 0x1D),
                    "Pixel Shift activation differs")
        for site, target in ((0xA028E6670, 0x4099017C), (0xA028E6690, 0x409902EC)):
            require(projected(foundation, patch_view, site, 8) == struct.pack("<Q", target),
                    "r10-c1 Photo Shooting Menu callback differs")
    return first_rows, first_pointers


class Layout:
    """Emit fixed data plus link-time virtual addresses of native callbacks."""

    def __init__(self):
        self.offset = RO
        self.lines = ['.section .photo_layout,"a",%progbits']

    def place(self, address, label=None):
        require(self.offset <= address < RW, "generated Photo Menu RO arrays overlap or escape reservation")
        self.lines.append(f".org {address - RO:#x}")
        self.offset = address
        if label:
            self.lines.extend((f".global {label}", f"{label}:"))

    def raw(self, data):
        for start in range(0, len(data), 24):
            self.lines.append(".byte " + ", ".join(f"{byte:#04x}" for byte in data[start:start+24]))
        self.offset += len(data)

    def quads(self, values):
        for value in values:
            self.lines.append(f".quad {value if isinstance(value, str) else hex(value)}")
        self.offset += len(values) * 8

    def source(self):
        return "\n".join(self.lines) + "\n"


def parent_event_program(stock, target):
    program = bytearray(read_original(stock, PARENT_TEMPLATE_EVENT, 0xBA0))
    require(unpack("4Q", program, 92 * EVENT_BYTES) == (0x3BB, 0, 0, 0x68C),
            "parent event template has no expected terminal")
    for index, event in PARENT_ACTIVATIONS.items():
        address = index * EVENT_BYTES
        require(unpack("4Q", program, address) == (event, 0x403B1BA8, 0x403B1C64 if index == 9 else 0, 0xC6),
                "parent activation event template differs")
        struct.pack_into("<Q", program, address + 0x18, target)
    return bytes(program)


def child_descriptor(original, flags, layout, rows, events, count, viewport=None):
    descriptor = bytearray(original)
    struct.pack_into("<I", descriptor, 0, flags)
    struct.pack_into("<3QH", descriptor, 8, layout, rows, events, count)
    if viewport:
        struct.pack_into("<4h", descriptor, 0x22, *viewport)
    return descriptor


def child_events(layout, address, stock, action, back=None):
    table = read_original(stock, CHILD_EVENTS_TEMPLATE, 15 * EVENT_BYTES)
    transitions = list(struct.iter_unpack("<4Q", table))
    require(tuple(row[0] for row in transitions) == CHILD_EVENTS, "child event template differs")
    layout.place(address)
    for event, callback, guard, target in transitions:
        if event in PARENT_ACTIVATIONS.values():
            require(callback == 0x403B1BA8 and guard == (0x403B1C64 if event == 0x29F else 0),
                    "child activate ABI changed")
            callback, target = action, 0x68C
        elif event in (0x285, 0x2A0, 0x306):
            require(target == 0x68D and callback == (0 if event == 0x306 else 0x403B1BA4)
                    and guard == (0x403B1C64 if event == 0x2A0 else 0),
                    "child back template differs")
            target = PARENT_PAGE
            if back:
                # Stock passes the mutable transition request only to the
                # action. The condition slot gets the notification result.
                callback = back
        layout.quads((event, callback, guard, target))


def lut_layout(stock):
    def resource(index):
        return list(unpack("17I", read_original(stock, 0x43DF2608 + index * 68, 68)))

    title, footer, select, status = [resource(index) for index in (1, 7, 8, 5)]
    require(title[14] == 0x2E5 and status[14] == 0x3E7 and select[0] == 0xABE,
            "Pixel Shift browser frame templates differ")
    # Keep title and progress in distinct rectangles in the fixed header.
    title[0], title[7], title[14] = 0x1F42, 340 | (48 << 16), 0x1400
    footer[14] = 0x1402
    select[0], select[14] = 0x1F4A, 0x1403
    back = select.copy()
    back[14] = 0x1404
    status[0], status[14] = 0x1F4A, 0x1405
    status[6:10] = [350 | (8 << 16), 714 | (48 << 16)] * 2
    status[10:14] = [56, 56, 39, 39]
    return b"".join(struct.pack("<17I", *row) for row in (resource(0), title, footer, select, back, status)) + bytes(68)


def descriptor_source(stock, foundation, released_patches, selection):
    require(selection in VALUES, "unsupported Photo Menu selection")
    children = [kind for kind in (BURST, LUT) if selection & kind]
    rows, pointers = parent_tables(foundation, released_patches, selection)
    parent = read_original(stock, PARENT_ORIG, 80)
    layout = Layout()
    layout.place(RO)
    layout.raw(child_descriptor(parent, 0x80001003, 0x43DCF680, PARENT_ROWS, PARENT_EVENTS,
                                PARENT_COUNTS[selection]))
    layout.place(PARENT_ROWS)
    layout.raw(rows)
    row_template = unpack("11I", rows, 46 * ROW_BYTES)
    require(row_template == (0x702, 0xA3C, 0x702, 0, 0x101040, 0xFFFF, 0x2D0D, 0x40004,
                             0xFFFFFFFF, 0xFFFFFFFF, 2), "parent row clone template differs")
    for kind in children:
        item, title, help_id, _, _ = PARENT_NEW[kind]
        row = list(row_template)
        row[0], row[1], row[2], row[6] = title, help_id, title, item
        layout.raw(struct.pack("<11I", *row))

    layout.place(PARENT_EVENTS)
    layout.raw(pointers)
    layout.quads([PARENT_NEW[kind][4] for kind in children])
    require(unpack("Q", pointers, 46 * 8)[0] == PARENT_TEMPLATE_EVENT, "parent template event pointer differs")
    for kind in children:
        _, _, _, child, address = PARENT_NEW[kind]
        layout.place(address)
        layout.raw(parent_event_program(stock, child))

    # Keep all child objects and their symbol order identical in every
    # variant. Only the selected child state records are published.
    stock_burst = read_original(stock, 0xA028CC610, 80)
    require(sha(stock_burst) == "2cbd67efd25080966d91d6666925be821b35c3f03b17d2b72736ad7365b04850",
            "stock burst descriptor template differs")
    layout.place(BURST_DESC)
    layout.raw(child_descriptor(stock_burst, 0x80001008, BURST_LAYOUT, BURST_ROWS, BURST_EVENTS, 2))
    layout.place(LUT_DESC)
    layout.raw(child_descriptor(stock[0x4BDF810:0x4BDF860], 0x80001818, LUT_LAYOUT, LUT_ROWS, LUT_EVENTS,
                                LUT_ROW_COUNT, (6, 60, 714, 418)))
    for address, prefix in ((BURST_VECTOR, "photo_burst"), (LUT_VECTOR, "photo_lut")):
        layout.place(address)
        layout.quads((prefix + "_entry", prefix + "_exit", 0x403B2210, 0, prefix + "_refresh"))
    layout.place(BURST_LAYOUT)
    burst_layout = bytearray(read_original(stock, 0x43DD0930, 0x110))
    require(unpack("I", burst_layout, 0x44)[0] == 0x15A and unpack("I", burst_layout, 0x7C)[0] == 0x157,
            "burst title location differs")
    struct.pack_into("<I", burst_layout, 0x44, 0x1F44)
    layout.raw(burst_layout)
    layout.place(BURST_ROWS)
    template = list(unpack("11I", read_original(stock, 0x43DD0A40, ROW_BYTES)))
    require(template[4] == 0x10104D and template[6] == 0x2AC7, "burst value row template differs")
    for index in range(2):
        row = template.copy()
        row[0], row[6] = 0x1F45 + index, 0x3CCC + index
        layout.raw(struct.pack("<11I", *row))
    layout.place(BURST_EVENTS)
    layout.quads([BURST_EVENT_TABLE] * 2)
    child_events(layout, BURST_EVENT_TABLE, stock, "photo_burst_activate")
    layout.place(LUT_LAYOUT)
    layout.raw(lut_layout(stock))
    layout.place(LUT_ROWS)
    template = list(unpack("11I", read_original(stock, 0x43F1F704, ROW_BYTES)))
    require(template[4] == 0x101E00 and template[6] == 0x4675, "LUT browser row template differs")
    for index in range(LUT_ROW_COUNT):
        row = template.copy()
        row[0] = {0: 0x1F47, 22: 0x1F48, 23: 0x1F49}.get(index, 0x1F4A)
        row[4] |= 65
        row[6] = 0x4800 + index
        layout.raw(struct.pack("<11I", *row))
    layout.place(LUT_EVENTS)
    layout.quads([LUT_EVENT_TABLE] * LUT_ROW_COUNT)
    child_events(layout, LUT_EVENT_TABLE, stock, "photo_lut_activate", "photo_lut_back_action")
    layout.place(0x40B6EF20, "photo_feature_selection")
    layout.raw(struct.pack("<I", selection))
    return layout.source()


def child_state(stock, page, vector, descriptor):
    state = bytearray(read_original(stock, CHILD_TEMPLATE, 96))
    require(unpack("I", state)[0] == 0x001E0002 and unpack("Q", state, 0x50)[0] == 0xA028CC610,
            "stock child page state template differs")
    struct.pack_into("<I", state, 0, (page << 16) | 2)
    struct.pack_into("<Q", state, 0x28, vector)
    struct.pack_into("<Q", state, 0x50, descriptor)
    return bytes(state)


def hooks_for(stock, selection, *, plan_a=False):
    yield Patch(HOOK, POINTER, PARENT_POINTER, read_original(stock, PARENT_POINTER, 8), struct.pack("<Q", RO), 1)
    for site, old, new in TEXT_HOOKS:
        yield Patch(HOOK, INSTRUCTION, site, bytes.fromhex(old), bytes.fromhex(new), 0)
    if selection & BURST:
        yield Patch(HOOK, DATA, BURST_STATE, bytes(96), child_state(stock, BURST_PAGE, BURST_VECTOR, BURST_DESC), 1)
    if selection == BURST:
        for site, target in BURST_POWER_HOOKS:
            displacement = target - site
            require(displacement % 4 == 0 and -(1 << 27) <= displacement < (1 << 27), 'burst power branch out of range')
            branch = struct.pack('<I', 0x14000000 | ((displacement // 4) & 0x3FFFFFF))
            yield Patch(HOOK, INSTRUCTION, site, BURST_POWER_LOAD, branch, 0)
    site, old, new = OPEN_HOOK
    yield Patch(HOOK, INSTRUCTION, site, bytes.fromhex(old), bytes.fromhex(new), 0)
    if selection & LUT:
        yield Patch(HOOK, DATA, LUT_STATE, bytes(96), child_state(stock, LUT_PAGE, LUT_VECTOR, LUT_DESC), 1)
    if plan_a and selection & LUT:
        yield Patch(HOOK, INSTRUCTION, POST_LUT_HOOK, POST_LUT_PREIMAGE,
                    branch_link(POST_LUT_HOOK, POST_LUT_TRAMPOLINE), 0)


def tool(llvm, name):
    path = llvm / (name + ".exe")
    return path if path.is_file() else llvm / name


def execute(command, timeout=90):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"{command[0]} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout


def inspect_menu_elf(path, llvm, stock, foundation, *, post_lut=False):
    data = path.read_bytes()
    kind, machine, version, entry, phdr, shdr, _, _, stride, count, shstride, shcount, _ = unpack("HHIQQQIHHHHHH", data, 16)
    require(data[:16] == b"\x7fELF\x02\x01\x01" + bytes(9)
            and (kind, machine, version, stride, shstride) == (2, 183, 1, 56, 64),
            "wrong Photo Menu ELF layout")
    require(not execute([tool(llvm, "llvm-nm"), "--undefined-only", path]).strip(), "unresolved Photo Menu symbol")
    for index in range(shcount):
        _, section, _, _, _, size, *_ = unpack("II4QII2Q", data, shdr + index * shstride)
        require(section not in (4, 9) or not size, "unresolved Photo Menu ELF relocation")

    symbols = {parts[2]: int(parts[0], 16)
               for line in execute([tool(llvm, "llvm-nm"), "-n", path]).splitlines()
               if len(parts := line.split()) == 3}
    require({symbol: symbols.get(symbol) for symbol in ("photo_open_hook", "photo_stock_open", "photo_text_shim")}
            == {"photo_open_hook": RX, "photo_stock_open": RX + 0x80, "photo_text_shim": RX + 0x100},
            "fixed hook symbol layout differs")
    require(entry == symbols.get("fx_native_pack_entry"), "Photo Menu native entry changed")
    require({name: symbols.get(name) for name in FLIGHT_SYMBOLS} == FLIGHT_SYMBOLS,
            "fixed flight recorder or heartbeat symbols moved")
    require((symbols.get('photo_burst_power_off'), symbols.get('photo_burst_power_cancel')) ==
            tuple(target for _, target in BURST_POWER_HOOKS), 'burst power hook layout differs')
    extras = (POST_LUT_SEGMENT, *POST_WORKER_SEGMENTS) if post_lut else ()
    menu_spans = SEGMENTS if count == 4 + len(extras) else (*SEGMENTS[:2], (RW, ARENA[1], 6, WRITE))
    spans = (*menu_spans, *extras)
    require(count == len(spans), "unexpected number of Photo Menu ELF segments")
    if post_lut:
        require((symbols.get("photo_post_lut_tap"), symbols.get("photo_post_lut_close_entry"),
                 symbols.get("photo_post_lut_metrics"), symbols.get("photo_post_lut_fifo"))
                == (POST_LUT_TRAMPOLINE, POST_LUT_CLOSE, POST_LUT_ARENA[0],
                    POST_LUT_ARENA[0] + POST_LUT_TELEMETRY_BYTES), "fixed Plan A tap symbols moved")
        require(symbols.get("photo_post_lut_worker_metrics") == POST_WORKER_METRICS and
                POST_WORKER_ARENA[0] <= symbols.get("photo_post_lut_worker_slice", 0) < POST_WORKER_SEGMENTS[0][1],
                "fixed Plan A worker symbols moved")
    records = []
    headers = [unpack("II6Q", data, phdr + index * stride) for index in range(count)]
    for begin, end, perm, action in spans:
        header, = (row for row in headers if row[3] == begin)
        typ, flags, offset, va, pa, file_size, memory_size, alignment = header
        require((typ, flags, va, pa, alignment) == (1, perm, begin, begin, 4096)
                and 0 < memory_size <= end - begin and file_size <= memory_size and offset + file_size <= len(data),
                "Photo Menu ELF segment moved or exceeded its reservation")
        require(end != ARENA[1] or begin + memory_size == end, "resident worker stack coverage differs")
        old = read_original(foundation, begin, memory_size)
        require(old == bytes(memory_size) == read_original(stock, begin, memory_size), "populated Photo Menu reservation")
        records.append(Patch(IMAGE, action, begin, old, data[offset:offset+file_size].ljust(memory_size, b"\0")))
    require(RX <= entry < RX + len(records[0].new)
            and records[0].new[0x80:0x88].hex() == "f60f1df81ef5dd17", "open trampoline machine code differs")
    verify_flight_image(records)
    verify_text_shim(records[0].new, symbols['photo_text_lookup'])
    return records, entry


def verify_flight_image(records):
    code = next(p for p in records if p.kind == IMAGE and p.address == RX)
    state = next(p for p in records if p.kind == IMAGE and p.address == RW)
    require(unpack("II", code.new, 0x344) == (0x46523431, 0x48425431),
            "flight recorder or heartbeat ABI marker differs")
    begin = FLIGHT_SYMBOLS["photo_flight_ring"] - RW
    end = FLIGHT_END - RW
    require(state.flags == WRITE and state.new[begin:end] == bytes(end - begin),
            "flight recorder and heartbeat must start in zeroed writable RAM")


def verify_post_lut_image(records, enabled):
    hook = [p for p in records if p.address == POST_LUT_HOOK]
    state = [p for p in records if p.address == POST_LUT_ARENA[0]]
    worker = {p.address: p for p in records if POST_WORKER_ARENA[0] <= p.address < POST_WORKER_ARENA[1]}
    if not enabled:
        require(not hook and not state and not worker, "composition with Plan A disabled exposes its hook or pages")
        code = next((p for p in records if p.kind == IMAGE and p.address == RX), None)
        require(code is None or unpack("I", code.new, POST_LUT_CLOSE-RX+4) != (POST_LUT_MARKER,),
                "composition with Plan A disabled exposes its close veneer")
        return
    code = next(p for p in records if p.kind == IMAGE and p.address == RX)
    require(code.new[POST_LUT_TAIL_BRANCH-RX:POST_LUT_TAIL_BRANCH-RX+4]
            == _word_branch(POST_LUT_TAIL_BRANCH, POST_LUT_ORIGINAL)
            and unpack("I", code.new, POST_LUT_CLOSE-RX+4) == (POST_LUT_MARKER,),
            "Plan A stock tail branch or close veneer marker differs")
    require(len(hook) == 1 and (hook[0].kind, hook[0].flags, hook[0].old, hook[0].new)
            == (HOOK, INSTRUCTION, POST_LUT_PREIMAGE, branch_link(POST_LUT_HOOK, POST_LUT_TRAMPOLINE)),
            "Plan A instruction hook differs")
    size = POST_LUT_TELEMETRY_BYTES + POST_LUT_FIFO_BYTES
    initial = struct.pack("<4I", 0x31414C50, 1, POST_LUT_TELEMETRY_BYTES, 32).ljust(size, b"\0")
    initial += struct.pack("<3I", 0x33414C50, 1, POST_WORKER_METRIC_BYTES).ljust(POST_WORKER_METRIC_BYTES, b"\0")
    require(len(state) == 1 and (state[0].kind, state[0].flags, state[0].old, state[0].new)
            == (IMAGE, WRITE, bytes(len(initial)), initial), "Plan A telemetry/FIFO initialized RAM differs")
    require(len(worker) == len(POST_WORKER_SEGMENTS) and all(
        begin in worker and worker[begin].kind == IMAGE and worker[begin].flags == flags and
        0 < len(worker[begin].new) <= end - begin for begin, end, _, flags in POST_WORKER_SEGMENTS),
        "Plan A worker image permissions or extent differ")


def compile_menu(stock, foundation, released_patches, llvm, output, selection, *, plan_a=False):
    output.mkdir(parents=True)
    generated = output / "photo_layout.S"
    generated.write_text(descriptor_source(stock, foundation, released_patches, selection), encoding="ascii")
    sources = [MENU_SOURCE / name for name in MENU_UNITS]
    post_lut = plan_a and bool(selection & LUT)
    if post_lut:
        sources.extend(MENU_SOURCE / name for name in POST_LUT_UNITS)
        sources.extend(POST_LUT_EXTRA)
    sources.extend((generated, ROOT / "src/memory.c"))
    common = ["--target=aarch64-none-elf", "-Oz", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
              "-fno-builtin", "-fno-pic", "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
              "-ffunction-sections", "-fdata-sections", "-mgeneral-regs-only", "-mstrict-align", "-mno-outline-atomics",
              "-DFX_FREESTANDING=1", "-I", ROOT / "include"]
    if post_lut:
        common.append("-DFX_Z8_POST_LUT_TAP=1")
    objects = []

    def run(name, *args):
        return execute([tool(llvm, name), *args])

    for source in sources:
        destination = output / (source.stem + ".o")
        flags = ["-std=c11"] if source.suffix == ".c" else []
        if source.name == "post_lut_codec.c":
            flags.append("-Os")
        compile_audited_unit(run, (*common, *flags), source, destination)
        objects.append(destination)
    elf = output / "photo_menu.elf"
    execute([tool(llvm, "ld.lld"), "-m", "aarch64elf", "--build-id=none", "-z", "max-page-size=4096",
             "--gc-sections", "-T", MENU_SOURCE / "photo_menu.ld", *objects, "-o", elf])
    records, entry = inspect_menu_elf(elf, llvm, stock, foundation, post_lut=post_lut)
    identity = int.from_bytes(bytes.fromhex(sha(elf.read_bytes()))[:8], "little") or 1
    capsule = encode([*records, *hooks_for(stock, selection, plan_a=plan_a)], identity, REQUIRED, entry)
    return dict(mask=MASK, value=selection, capsule=capsule)


def component_variants(components, arena=ARENA, reservation="Photo Menu reserved arena", *, additional=()):
    """Read every variant, including inactive masks, to check arena coexistence."""
    unique = {}
    for data in components:
        metadata = decode_component(data, target=TARGET, requires_id=REQUIRED)
        unique[metadata["sha256"]] = (metadata, data)
    checked = {}
    for checksum, (metadata, data) in unique.items():
        for variant in metadata["variants"]:
            value = variant["value"]
            capsule = decode_component(data, target=TARGET, requires_id=REQUIRED, selection=value)["capsule"]
            for patch in decode(capsule)["patches"]:
                for (begin, end), name in ((arena, reservation), *additional):
                    require(not (patch.address < end and patch.address + len(patch.new) > begin),
                            f"{metadata['id']} variant {value:#x} intersects {name} at {patch.address:#x}")
        checked[checksum] = dict(id=metadata["id"], variants=len(metadata["variants"]))
    return checked


def verify_jpeg_rx_peers(components):
    """Scan every variant of each component that can accompany the new JPEG provider."""
    scanned = verify_jpeg_peers(components)
    return dict(start=hex(JPEG_RX_EXTENSION[0]), end=hex(JPEG_RX_EXTENSION[1]),
                stock_zero=True, foundation_zero=True, collisions=scanned['collisions'], peers=scanned['peers'])


def section_report(capsule):
    names = {EXEC: "RX", 0: "RO", WRITE: "RW"}
    return [dict(address=hex(p.address), bytes=len(p.new), permissions=names[p.flags], sha256=sha(p.new))
            for p in capsule["patches"] if p.kind == IMAGE]


def audited_image(elf, records, llvm, isolated):
    """Match audited linked load bytes to the sealed component, including zero-fill."""
    data = elf.read_bytes()
    table, = unpack("Q", data, 32)
    stride, count = unpack("HH", data, 54)
    loads = []
    require(stride == 56 and count == len(records), f"{elf}: program header layout differs")
    for index, record in enumerate(records):
        kind, flags, offset, va, pa, file_size, memory_size, alignment = unpack("II6Q", data, table + index * stride)
        permissions = {"RX": 5, "RO": 4, "RW": 6}[record["permissions"]]
        require((kind, flags, va, pa, memory_size, alignment) ==
                (1, permissions, int(record["address"], 16), int(record["address"], 16), record["bytes"], 4096)
                and file_size <= memory_size and offset + file_size <= len(data)
                and sha(data[offset:offset+file_size].ljust(memory_size, b"\0")) == record["sha256"],
                f"{elf}: load segment differs from sealed component")
        loads.append(dict(**record, file_bytes=file_size, zero_fill_bytes=memory_size - file_size))
    simd = audit_simd(lambda name, *args: execute([tool(llvm, name), *args]), elf, isolated)
    return dict(segments=loads, simd_audit=simd)


def verify_plan_preimages(plan, foundation):
    runtime_verified = 0
    bootstrap_roots = []
    pages = {}
    if plan is None:
        return dict(file_preimages=0, approved_bootstrap_roots=[], image_pages=0)
    for patch in decode(plan)["patches"]:
        try:
            original = read_original(foundation, patch.address, len(patch.old))
        except ValueError:
            root = patch.address, patch.flags, patch.old.hex(), patch.new.hex()
            require(patch.kind == HOOK and root in APPROVED_BSS, f"unverified native target {patch.address:#x}")
            bootstrap_roots.append(hex(patch.address))
        else:
            require(original == patch.old, f"foundation native preimage differs at {patch.address:#x}")
            runtime_verified += 1
        if patch.kind == IMAGE:
            for page in range(patch.address // 4096, (patch.address + len(patch.new) - 1) // 4096 + 1):
                pages[page] = pages.get(page, 0) | patch.flags
                require(pages[page] != (EXEC | WRITE), f"native page {page * 4096:#x} would be writable and executable")
    return dict(file_preimages=runtime_verified, approved_bootstrap_roots=bootstrap_roots, image_pages=len(pages))


def loader_usage(plan):
    patches = decode(plan)["patches"] if plan else []
    pages = {page for patch in patches for page in patch_pages(patch)}
    require(REVOKED not in pages and len(patches) < 1024 and len(pages) + 1 < 1536,
            "composition exceeds cold-retry3 loader record/page budget")
    return dict(records=len(patches), pages=len(pages) + 1)


def verify_menu_projection(plan, foundation, released_patches, expected):
    patches = decode(plan)["patches"] if plan else []
    if not expected:
        require(unpack("Q", projected(foundation, patches, PARENT_POINTER, 8))[0] == PARENT_ORIG,
                "stock Photo Shooting page redirect was enabled")
        require(unpack("H", projected(foundation, patches, PARENT_ORIG, 80), 0x20)[0] == 47,
                "stock Photo Shooting Menu row count differs")
        return dict(rows=47)
    require(unpack("Q", projected(foundation, patches, PARENT_POINTER, 8))[0] == RO,
            "native Photo Shooting page redirect is missing")
    descriptor = projected(foundation, patches, RO, 80)
    count = PARENT_COUNTS[expected]
    source_desc = read_original(foundation, PARENT_ORIG, 80)
    require(descriptor == child_descriptor(source_desc, 0x80001003, 0x43DCF680, PARENT_ROWS, PARENT_EVENTS, count),
            "native Photo Shooting page descriptor differs")
    rows = projected(foundation, patches, PARENT_ROWS, count * ROW_BYTES)
    events = projected(foundation, patches, PARENT_EVENTS, count * 8)
    first_rows, first_events = parent_tables(foundation, released_patches, expected)
    require(rows[:47*ROW_BYTES] == first_rows == projected(foundation, patches, PARENT_ORIG_ROWS, 47 * ROW_BYTES)
            and events[:47*8] == first_events == projected(foundation, patches, PARENT_ORIG_EVENTS, 47 * 8),
            "first 47 effective rows or event pointers differ")
    index = 47
    for bit, state, pointer, vector, desc, child_count in (
            (BURST, BURST_STATE, BURST_PAGE, BURST_VECTOR, BURST_DESC, 2),
            (LUT, LUT_STATE, LUT_PAGE, LUT_VECTOR, LUT_DESC, LUT_ROW_COUNT)):
        actual = projected(foundation, patches, state, 96)
        if expected & bit:
            item, title, help_id, _, event_address = PARENT_NEW[bit]
            row = unpack("11I", rows, index * ROW_BYTES)
            require((row[0], row[1], row[2], row[6]) == (title, help_id, title, item)
                    and unpack("Q", events, index * 8)[0] == event_address, "appended parent row differs")
            require(projected(foundation, patches, event_address, 0xBA0) == parent_event_program(foundation, pointer),
                    "appended parent event program differs")
            require(actual == child_state(foundation, pointer, vector, desc)
                    and unpack("H", projected(foundation, patches, desc, 80), 0x20)[0] == child_count,
                    "published child page differs")
            index += 1
        else:
            require(actual == bytes(96), "non-selected child page became visible")
    for site, old, new in TEXT_HOOKS:
        require(projected(foundation, patches, site, 4).hex() == new, "shared text shim is missing")
    site, _, new = OPEN_HOOK
    require(projected(foundation, patches, site, 4).hex() == new,
            "Photo Menu boot-file open hook is missing")
    return dict(rows=count, effective_rows_sha256=sha(first_rows), effective_event_pointers_sha256=sha(first_events),
                pixel_shift_item=hex(unpack("I", first_rows, PIXEL_ROW * ROW_BYTES + 24)[0]),
                pixel_shift_event_pointer=hex(PIXEL_EVENT))


def verify_compositions(output, foundation, llvm, *, plan_a=False):
    """Compare complete production C composer plans to the Python plans."""
    photo = bundle_at(output / "photo_tools.wlm")
    lut = bundle_at(output / f"{CUBE}.wlm")
    release = released_photo()
    companions = peer_bundles()
    v051_card, november_release = exact_card_sets()
    legacy_rear = bundle_at(LEGACY_REAR, LEGACY_REAR_SHA)
    legacy_jpeg = bundle_at(LEGACY_JPEG, LEGACY_JPEG_SHA)
    photo_rows = {row["id"]: row for row in photo["components"]}
    lut_rows = {row["id"]: row for row in lut["components"]}
    require(set(photo_rows) == {*R10_COMPONENT_SHA, NAME} and set(lut_rows) == {"jpeg_lut", "lut_preview", NAME},
            "delivered WLM component lists differ")
    standalone_packages = {}
    jpeg_dir = "jpeg-preview" if plan_a else "jpeg"
    for provider, directory in (("jpeg_lut", jpeg_dir), ("lut_preview", "rear")):
        standalone = bundle_at(output / directory / f"{provider}.wlm")
        require(bundle_components(standalone) == [lut_rows[provider]["data"]],
                f"standalone {provider} differs from its combined component")
        standalone_packages[f"{directory}/{provider}.wlm"] = summary(standalone)
    if plan_a:
        standalone = bundle_at(output / "jpeg/jpeg_lut.wlm")
        require(bundle_components(standalone) != [lut_rows["jpeg_lut"]["data"]],
                "standalone JPEG encoder and bundled preview provider must use separate native images")
        standalone_packages["jpeg/jpeg_lut.wlm"] = summary(standalone)
    raw = decode_component(lut_rows["jpeg_lut"]["data"], target=TARGET, requires_id=REQUIRED,
                           selection=LUT | 0x100)["capsule"]
    hooks = {patch.address for patch in decode(raw)["patches"] if patch.kind == HOOK}
    require(hooks == (set() if plan_a else {site for site, _ in JPEG_HOOKS}),
            "combined JPEG provider hooks differ from the selected route")
    require(all(photo_rows[row["id"]]["data"] == row["data"] for row in release["components"]),
            "the Photo Tools WLM changed r10-c1 native bytes")
    require(lut_rows["lut_preview"]["version"] == 2 and lut_rows["lut_preview"]["selector_bit"] == 0x400
            and lut_rows["lut_preview"]["rank"] == 130 and lut_rows["jpeg_lut"]["selector_bit"] == 0x100
            and lut_rows["jpeg_lut"]["rank"] == 121, "LUT provider version, bit or rank differs")
    shared = photo_rows[NAME]
    require(shared["data"] == lut_rows[NAME]["data"] and
            (shared["version"], shared["selector_bit"], shared["rank"]) == (1, 0, 140)
            and [(row["mask"], row["value"]) for row in shared["variants"]] == [(MASK, v) for v in VALUES],
            "WLM shared menu deduplication bytes or selector differ")
    require(lut["frontend_metadata"]["required"] == 0, "headless LUT frontend declares capabilities")

    released, _ = compose_components(bundle_components(release), target=TARGET, requires_id=REQUIRED)
    released_patches = decode(released)["patches"]
    all_peers = [bundle for name, bundle in companions.items() if name != "photo_tools"]
    peer_components = [
        *(row["data"] for bundle in all_peers for row in bundle["components"]),
        *bundle_components(companions["photo_tools"]), *bundle_components(release),
        *bundle_components(legacy_rear), *bundle_components(legacy_jpeg),
        lut_rows["lut_preview"]["data"],
    ]
    verified_peers = component_variants([*peer_components, lut_rows["jpeg_lut"]["data"]])
    jpeg_rx_peers = verify_jpeg_rx_peers([*peer_components, shared["data"]])
    all_components = [*peer_components, lut_rows["jpeg_lut"]["data"], shared["data"]]
    post_lut_peers = post_worker_peers = None
    if plan_a:
        untouched_components = [
            *peer_components, lut_rows["jpeg_lut"]["data"],
            *(row["data"] for bundle in (*v051_card, *november_release) for row in bundle["components"]),
        ]
        post_lut_peers = component_variants(untouched_components, POST_LUT_ARENA, "Plan A RAM pages",
                                           additional=(((POST_LUT_HOOK, POST_LUT_RETURN), "Plan A BL site"),))
        post_worker_peers = component_variants(untouched_components, POST_WORKER_ARENA, "Plan A worker pages")
    provider_peers = {}
    for provider, span in PROVIDER_ARENAS.items():
        peers = [data for data in all_components
                 if decode_component(data, target=TARGET, requires_id=REQUIRED)["id"] != provider]
        scanned = component_variants(peers, span, f"{provider} reserved arena")
        provider_peers[provider] = dict(start=hex(span[0]), end=hex(span[1]), collisions=0, peers=scanned)

    cases = (
        ("stock_no_modules", [], 0, REQUIRED, 0, None),
        ("stock_core_rejects_native_dependency", [photo, lut], 0, 0, 10, "component target/dependency"),
        ("photo_tools_only", [photo], BURST, REQUIRED, 0, None),
        ("cube_lut_only", [lut], LUT, REQUIRED, 0, None),
        ("both", [photo, lut], MASK, REQUIRED, 0, None),
        ("both_all_peers", [photo, lut, *all_peers], MASK, REQUIRED, 0, None),
        ("legacy_rear_new_photo_tools", [photo, legacy_rear, legacy_jpeg], BURST, REQUIRED, 0, None),
        ("legacy_rear_duplicate_rejected", [photo, lut, legacy_rear], 0, REQUIRED, 2, "conflicting component"),
        ("legacy_jpeg_duplicate_rejected", [photo, lut, legacy_jpeg], 0, REQUIRED, 2, "conflicting component"),
        ("legacy_photo_tools_duplicate_rejected", [photo, companions["photo_tools"]], 0, REQUIRED, 2,
         "conflicting component"),
    )
    results = {}
    with TemporaryDirectory(prefix="z8-photo-composer-", dir=BUILD) as temp:
        work = Path(temp)
        exe = work / "composer.exe"
        sources = [ROOT / name for name in ("tests/test_wlm_native_driver.c", "src/wlm_native.c",
                                           "src/memory.c", "src/sha256.c")]
        execute([tool(llvm, "clang"), "-std=c11", "-O1", "-I", ROOT / "include", *sources, "-o", exe])

        def run_c(destination, files, required, fail_at=0):
            return json.loads(execute([exe, fail_at, destination, TARGET.hex(), format(required, "x"), *files]))

        for case, bundles, menu, required, status, error in cases:
            components = [component for bundle in bundles for component in bundle_components(bundle)]
            files = []
            for component in components:
                path = work / (sha(component) + ".wnc")
                if not path.exists():
                    path.write_bytes(component)
                files.append(path)
            destination = work / (case + ".fnc")
            actual = run_c(destination, files, required)
            require(actual["result"] == status and not actual["live"], f"C composer failed {case}: {actual}")
            modules = [bundle["module_id"] for bundle in bundles]
            if error is not None:
                try:
                    compose_components(components, target=TARGET, requires_id=required)
                except ValueError as exc:
                    require(error in str(exc), f"unexpected host rejection of {case}: {exc}")
                else:
                    raise ValueError(f"host composer accepted rejected case {case}")
                require(not destination.exists() and not actual["bytes"] and not actual["entries"],
                        "C composer rejection retained native state")
                results[case] = dict(modules=modules, c_result=status, python_rejection=error)
                continue
            expected, meta = compose_components(components, target=TARGET, requires_id=required)
            require((actual["selection"], actual["entries"]) == (meta["selection"], meta["entries"])
                    and (destination.read_bytes() if destination.exists() else None) == expected,
                    f"C/Python composition differs in {case}")
            require(actual["bytes"] == len(expected or b""), f"C native size differs in {case}")
            result = dict(modules=modules, compose=meta, c_result=status, c_matches_python=True,
                          **loader_usage(expected),
                          **verify_plan_preimages(expected, foundation),
                          **verify_menu_projection(expected, foundation, released_patches, menu))
            if menu:
                require(meta["components"].count(NAME) == 1, "shared Photo Menu entry published more than once")
            if case == "both_all_peers":
                active_peers = set(meta["components"]) - {"jpeg_lut"}
                scanned_peers = {row["id"] for row in jpeg_rx_peers["peers"].values()}
                require(len(active_peers) == 14 and active_peers <= scanned_peers,
                        "all 14 active JPEG peer components must be present and scanned")
                failed = work / "allocation-failure.fnc"
                for allocation in range(1, actual["allocations"]+1):
                    fault = run_c(failed, files, required, fail_at=allocation)
                    require(fault["result"] == 4 and not fault["live"] and not failed.exists() and
                            not fault["entries"] and not fault["bytes"], f"composer allocation {allocation} leaked")
                result["allocation_failures_replayed"] = actual["allocations"]
            results[case] = result

        card_results = {}
        for name, peers in (("v051", v051_card), ("2026.11.28-release", november_release)):
            peers = [bundle for bundle in peers if bundle["module_id"] != CUBE]
            components = [component for bundle in (*peers, lut) for component in bundle_components(bundle)]
            files = []
            for component in components:
                path = work / (sha(component) + ".wnc")
                if not path.exists():
                    path.write_bytes(component)
                files.append(path)
            expected, meta = compose_components(components, target=TARGET, requires_id=REQUIRED)
            require(expected is not None and meta["selection"] == 0x57F,
                    f"unexpected {name} card selection")
            patches = decode(expected)["patches"]
            stats = budget(patches, len(expected))
            for patch in patches:
                validate_record(patch, foundation, foundation, candidate=False)
            verify_post_lut_image(patches, plan_a)
            destination = work / f"{name}.fnc"
            actual = run_c(destination, files, REQUIRED)
            require((actual["result"], actual["live"], actual["selection"], actual["entries"], actual["bytes"])
                    == (0, 0, meta["selection"], meta["entries"], len(expected))
                    and destination.read_bytes() == expected, f"C/Python card composition differs in {name}")
            card_results[name] = dict(selection=hex(meta["selection"]), components=meta["components"],
                                      companion_packages={peer["module_id"]: summary(peer)["package_sha256"]
                                                          for peer in peers},
                                      c_result=actual["result"], c_matches_python=True, **stats)

    selected = {"photo_tools": 0x510, "shared.locale": 0x5FF, "shared.movie": 0x5FF,
                "jpeg_lut": 0x510, "lut_preview": 0x510, NAME: 0x510}
    sections = {}
    for name, row in {**photo_rows, **lut_rows}.items():
        raw = decode_component(row["data"], target=TARGET, requires_id=REQUIRED, selection=selected[name])["capsule"]
        sections[name] = section_report(decode(raw))
    jpeg_rx, = (row for row in sections["jpeg_lut"] if row["permissions"] == "RX")
    require(int(jpeg_rx["address"], 16) == JPEG_RX_EXTENSION[0] and jpeg_rx["bytes"] <= 0x8000,
            "linked JPEG RX does not fit its extended reservation")
    menu_sections = []
    for value in VALUES:
        raw = decode_component(shared["data"], target=TARGET, requires_id=REQUIRED, selection=value)["capsule"]
        capsule = decode(raw)
        verify_flight_image(capsule["patches"])
        verify_post_lut_image(capsule["patches"], plan_a and bool(value & LUT))
        rx, = (patch.new for patch in capsule['patches'] if patch.kind == IMAGE and patch.address == RX)
        verify_text_shim(rx)
        geometry = audited_image(output / "native" / f"{value:03x}" / "photo_menu.elf",
                                 section_report(capsule), llvm, ())
        menu_sections.append(dict(mask=MASK, value=value, sha256=sha(raw),
                                  sections=geometry["segments"], simd_audit=geometry["simd_audit"]))
    provider_images = {
        "jpeg_lut": audited_image(output / jpeg_dir / "native.elf", sections["jpeg_lut"], llvm,
                                   () if plan_a else ("jpeg_cube_cache_row_neon", "jpeg_neon_sentinel")),
        "lut_preview": audited_image(output / "rear/native.elf", sections["lut_preview"], llvm,
                                     ("layer0_grade_nv12_planes_neon", "layer0_neon_sentinel")),
    }
    return dict(route="plan-a" if plan_a else "route2", combined_jpeg_provider="preview-only" if plan_a else "pre-encode",
                packages={row["module_id"]: summary(row) for row in (photo, lut)},
                standalone_packages=standalone_packages,
                r10_c1_native_identical=R10_COMPONENT_SHA, shared_component_identical=shared["sha256"],
                flight_recorder=dict(veneer=hex(FLIGHT_SYMBOLS["photo_flight_entry"]),
                                     ring=hex(FLIGHT_SYMBOLS["photo_flight_ring"]),
                                     head=hex(FLIGHT_SYMBOLS["photo_flight_head"]), records=64, record_bytes=32,
                                     heartbeat_abi=hex(FLIGHT_SYMBOLS["photo_heartbeat_abi"]),
                                     heartbeat=hex(FLIGHT_SYMBOLS["photo_heartbeat_slots"]),
                                     heartbeat_slots=8, heartbeat_slot_bytes=32,
                                     watchdog=hex(FLIGHT_SYMBOLS["photo_watchdog_status"]), watchdog_bytes=32,
                                     end=hex(FLIGHT_END)),
                component_sections=sections, provider_images=provider_images, menu_variants=menu_sections,
                all_compositions=results, exact_card_compositions=card_results,
                post_lut_tap=dict(hook=hex(POST_LUT_HOOK), file_offset=hex(POST_LUT_HOOK-BASE),
                                  preimage=POST_LUT_PREIMAGE.hex(), trampoline=hex(POST_LUT_TRAMPOLINE),
                                  stock_target=hex(POST_LUT_ORIGINAL), stock_return=hex(POST_LUT_RETURN),
                                  telemetry=hex(POST_LUT_ARENA[0]), telemetry_bytes=POST_LUT_TELEMETRY_BYTES,
                                  fifo=hex(POST_LUT_ARENA[0]+POST_LUT_TELEMETRY_BYTES),
                                  fifo_bytes=POST_LUT_FIFO_BYTES, pages=3, peers=post_lut_peers) if plan_a else None,
                post_lut_worker=dict(telemetry=hex(POST_WORKER_METRICS), telemetry_bytes=POST_WORKER_METRIC_BYTES,
                                     arena=[hex(value) for value in POST_WORKER_ARENA],
                                     peers=post_worker_peers, combined_jpeg_provider="preview-only") if plan_a else None,
                peer_variant_scan=verified_peers, provider_peer_scan=provider_peers,
                jpeg_rx_extension=jpeg_rx_peers, camera_tested=False)


def build(stock_path, foundation_path, output, llvm, *, plan_a=False):
    # Providers also use the pinned paths and reject a foreign camera image.
    from build_z8_lut_preview import build as build_rear

    stock = stock_path.read_bytes()
    foundation = foundation_path.read_bytes()
    ingress = preimages(stock, foundation, plan_a=plan_a)
    require(output.is_relative_to(BUILD) and output != BUILD, "an output directory under build/ is required")
    require(not any(output.is_relative_to(path) for path in PRESERVED_OUTPUTS), "historical output is read-only")
    # Offline suites may be running concurrently and logging under the
    # delivery folder. Preserve those files and reject any package collision.
    existing_build = ("native", "photo_frontend", "cube_frontend", "jpeg", "jpeg-preview", "rear", "photo_tools.wlm",
                      f"{CUBE}.wlm", "validation.json")
    if output.exists():
        require(output.is_dir()
                and not any((output / name).exists() for name in existing_build),
                "new output or a collision-free official delivery directory required")
    output.parent.mkdir(parents=True, exist_ok=True)
    sources = [Path(__file__), PHOTO_SOURCE, *(MENU_SOURCE / unit for unit in MENU_UNITS), CARD_ABI,
               MENU_SOURCE / "photo_menu.h", MENU_SOURCE / "photo_menu.ld",
               ROOT / "host/build_z8_jpeg_lut.py", ROOT / "host/build_z8_lut_preview.py",
               ROOT / "host/z8_ui_profile.py",
               ROOT / "include/fenestra_z8_photo_lut.h", ROOT / "include/fenestra_z8_lut_release.h",
               ROOT / "src/memory.c"]
    if plan_a:
        sources.extend((*(MENU_SOURCE / unit for unit in POST_LUT_UNITS), *POST_LUT_EXTRA,
                        *(MENU_SOURCE / header for header in ("post_lut_worker.h", "post_lut_codec.h", "post_lut_card.h")),
                        ROOT / "host/verify_z8_post_lut_card.py", ROOT / "include/fenestra_sha256.h",
                        ROOT / "include/fenestra_z8_post_lut_queue.h"))
    for module in ("jpeg_lut", "lut_preview"):
        sources.extend(sorted(path for path in (ROOT / "modules" / module).iterdir() if path.is_file()))
    source_hashes = {path.relative_to(ROOT).as_posix(): sha(path.read_bytes()) for path in sources}
    glyphs = audit_chinese_glyphs(stock, (MENU_SOURCE / 'photo_ui.c').read_text(encoding='utf-8'))
    release = released_photo()
    companions = peer_bundles()
    photo_components = bundle_components(release)
    release_capsule, _ = compose_components(photo_components, target=TARGET, requires_id=REQUIRED)
    released_patches = decode(release_capsule)["patches"]
    with TemporaryDirectory(prefix=".z8-photo-menu-", dir=BUILD) as temp:
        stage = Path(temp) / output.name
        variants = [compile_menu(stock, foundation, released_patches, llvm,
                                 stage / "native" / f"{value:03x}", value, plan_a=plan_a) for value in VALUES]
        menu_component = encode_component(NAME, 1, 0, 140, variants, target=TARGET, requires_id=REQUIRED)
        # Each builder emits its native component and a standalone
        # packaging report. The combined package has its own headless frontend identity.
        with redirect_stdout(StringIO()):
            build_frontend([str(PHOTO_SOURCE), "--id", "photo_tools", "--target", "z8-c311",
                            "--required", hex(release["frontend_metadata"]["required"]),
                            "--output-dir", str(stage / "photo_frontend"), "--llvm-bin", str(llvm),
                            "--optimize", "s"])
            build_rear(stock_path, foundation_path, stage / "rear", llvm)
            build_frontend([str(CUBE_FRONTEND), "--id", CUBE, "--target", "z8-c311", "--required", "0",
                            "--output-dir", str(stage / "cube_frontend"), "--llvm-bin", str(llvm), "--optimize", "s"])
        photo_frontend = (stage / "photo_frontend/photo_tools.wlm").read_bytes()
        cube_frontend = (stage / "cube_frontend" / f"{CUBE}.wlm").read_bytes()
        rear = bundle_at(stage / "rear/lut_preview.wlm")
        jpeg_peers = [
            *(component for bundle in companions.values() for component in bundle_components(bundle)),
            *photo_components, *bundle_components(rear), menu_component,
            *bundle_components(bundle_at(LEGACY_REAR, LEGACY_REAR_SHA)),
            *bundle_components(bundle_at(LEGACY_JPEG, LEGACY_JPEG_SHA)),
        ]
        verify_jpeg_rx_peers(jpeg_peers)
        with redirect_stdout(StringIO()):
            build_jpeg(stock_path, foundation_path, stage / "jpeg", llvm, linked=True, shared_output=True,
                       peer_components=jpeg_peers)
            if plan_a:
                build_jpeg(stock_path, foundation_path, stage / "jpeg-preview", llvm, linked=True, shared_output=True,
                           peer_components=jpeg_peers, preview_only=True)
        jpeg = bundle_at(stage / ("jpeg-preview" if plan_a else "jpeg") / "jpeg_lut.wlm")
        photo_file = encode_bundle(photo_frontend, "photo_tools", [*photo_components, menu_component], TARGET)
        lut_file = encode_bundle(cube_frontend, CUBE,
                                 [*bundle_components(jpeg), *bundle_components(rear), menu_component], TARGET)
        (stage / "photo_tools.wlm").write_bytes(photo_file)
        (stage / f"{CUBE}.wlm").write_bytes(lut_file)
        verification = verify_compositions(stage, foundation, llvm, plan_a=plan_a)
        require(all(sha((ROOT / path).read_bytes()) == expected for path, expected in source_hashes.items()),
                "compiled Photo Menu sources changed during build")
        report = dict(schema="fenestra.z8-photo-menu-pure-wlm-v4/v1", stock_sha256=STOCK_SHA256,
                      foundation_sha256=FOUNDATION, requires_id=hex(REQUIRED), reference_r10_c1_sha256=RELEASE_SHA,
                      preimage_checks=ingress, sources=source_hashes, chinese_glyphs=glyphs, **verification)
        (stage / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if not output.exists():
            stage.rename(output)
        else:
            publish = sorted(stage.iterdir(), key=lambda path: path.name == "validation.json")
            require(not any((output / path.name).exists() for path in publish), "new build output collided during publication")
            published = []
            try:
                for path in publish:
                    published.append(path.rename(output / path.name))
            except OSError:
                for path in reversed(published):
                    path.rename(stage / path.name)
                raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=STOCK_PATH)
    parser.add_argument("--foundation", type=Path, default=FOUNDATION_PATH)
    parser.add_argument("--out-dir", "--output", dest="output", type=Path)
    parser.add_argument("--llvm-bin", type=Path, default=LLVM)
    parser.add_argument("--plan-a", action="store_true", help="build the offline post-write LUT experiment")
    parser.add_argument("--verify-only", action="store_true", help="check existing WLMs with the C/Python composers")
    args = parser.parse_args(argv)
    if args.output is None:
        args.output = PLAN_A_OUTPUT if args.plan_a else OUTPUT
    if args.verify_only:
        stock = args.stock.read_bytes()
        foundation = args.foundation.read_bytes()
        preimages(stock, foundation, plan_a=args.plan_a)
        glyphs = audit_chinese_glyphs(stock, (MENU_SOURCE / 'photo_ui.c').read_text(encoding='utf-8'))
        report = verify_compositions(args.output, foundation, args.llvm_bin, plan_a=args.plan_a)
        recorded = json.loads((args.output / "validation.json").read_bytes())
        require(recorded.get('chinese_glyphs') == glyphs and
                all(recorded.get(key) == value for key, value in json.loads(json.dumps(report)).items()),
                "verification differs from the build report")
    else:
        report = build(args.stock.resolve(), args.foundation.resolve(), args.output.resolve(), args.llvm_bin.resolve(),
                       plan_a=args.plan_a)
    print(json.dumps(dict(packages={name: dict(bytes=row["package_bytes"], sha256=row["package_sha256"])
                                    for name, row in report["packages"].items()},
                          compositions=list(report["all_compositions"]),
                          report=str(args.output / "validation.json")), indent=2))


if __name__ == "__main__":
    main()
