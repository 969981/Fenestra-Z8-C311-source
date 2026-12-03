"""Verify the pinned native filesystem boundaries for Plan A no-replace publication."""

import struct

from z8_native_arena import BASE


LOCK = 0xA02E81DD8
TAKE, RELEASE = 0x40D2BFB4, 0x40D2BF60
OPEN, CLOSE, RENAME, REMOVE = 0x408B6878, 0x408B7FF0, 0x408B8D48, 0x408B8A24
PREFIXES = {
    TAKE: '08300091027d5f8842040011027d0388a3ffff35bf3f03d5e903022a3f050071',
    RELEASE: 'f37bbfa9f30300aa68320091bf3f03d5027d5f8842040051027d0388a3ffff35',
    OPEN: 'e3031f2a01000014ff8301d1f96302a9f75b03a9f55304a9f37b05a9f803032a',
    CLOSE: 'f60f1df8f55301a9f37b02a9013c0012147c1053e2230091e003142acef9ff97',
    RENAME: 'ff8302d1fa2b00f9f96306a9f75b07a9f55308a9f37b09a9f70301aae1430091',
    REMOVE: 'ff8301d1f61b00f9f55304a9f37b05a9f503012ae1230091e2030091f30300aa',
}

# Public open, close, and rename wrappers each bracket the backend with
# the same Nikon semaphore. Both rename branches call the remove backend.
CALLS = {
    0x402DD524: TAKE, 0x402DD534: OPEN, 0x402DD540: RELEASE,
    0x402DD578: TAKE, 0x402DD580: CLOSE, 0x402DD58C: RELEASE,
    0x402DDA20: TAKE, 0x402DDA2C: RENAME, 0x402DDA38: RELEASE,
    0x408B8E58: REMOVE, 0x408B8EF8: REMOVE,
}
LOCK_REGISTERS = {0x402DD504: 22, 0x402DD560: 20, 0x402DDA04: 21}


def verify_mutation_abi(stock, foundation):
    """Match exact instruction bytes before admitting the adapter's fixed ABI."""
    for name, main in (('stock', stock), ('cold-retry3', foundation)):
        for address, prefix in PREFIXES.items():
            start = address - BASE
            if main[start:start + 32] != bytes.fromhex(prefix):
                raise ValueError(f'{name} filesystem helper prefix differs at {address:#x}')
        for site, destination in CALLS.items():
            expected = 0x94000000 | ((destination - site) // 4 & 0x3FFFFFF)
            if struct.unpack_from('<I', main, site - BASE)[0] != expected:
                raise ValueError(f'{name} filesystem call differs at {site:#x}')
        for address, reg in LOCK_REGISTERS.items():
            expected = tuple((0xD2800000 if shift == 0 else 0xF2800000) | (shift << 21) |
                             ((LOCK >> (shift * 16) & 0xFFFF) << 5) | reg for shift in range(4))
            if struct.unpack_from('<4I', main, address - BASE) != expected:
                raise ValueError(f'{name} filesystem lock literal differs at {address:#x}')
    return dict(lock=hex(LOCK), waiter_offset=12, idle_waiters=-1,
                open=hex(OPEN), close=hex(CLOSE), rename=hex(RENAME),
                native_rename_removes_destination=True)
