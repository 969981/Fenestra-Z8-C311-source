"""Shared synthetic WLM fixtures for host-side tests. No device, no native invocation."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'host'))

from wlm_native import encode_component
from z8_native_capsule import EXEC, IMAGE, Patch, encode
from z8_native_profile import STOCK_SHA256

TARGET = bytes.fromhex(STOCK_SHA256)


def frontend(version=3, extra=0):
    data = bytearray(156 + extra)
    data[:8] = b'FENESTRA'
    struct.pack_into('<4I', data, 8, version, 128, 1, 1)
    data[24:56] = TARGET
    struct.pack_into('<5IQ', data, 88, len(data), 4096, 0, 1, 0, 0)
    struct.pack_into('<I', data, 116, 1)
    if version == 3:
        struct.pack_into('<2I', data, 120, 32768, 4096)
    struct.pack_into('<6I', data, 128, 0, 152, 4, 4096, 5, 4096)
    data[152:156] = bytes.fromhex('c0035fd6')
    data[56:88] = hashlib.sha256(data[128:]).digest()
    return bytes(data)


def capsule(address, *, required=7):
    return encode([Patch(IMAGE, EXEC, address, bytes(4), bytes.fromhex('c0035fd6'))],
                  1, required, address)


def component(name, bit, *, version=1, address, rank, required=7):
    return encode_component(name, version, bit, rank,
                             [dict(mask=0, value=0, capsule=capsule(address, required=required))],
                             target=TARGET, requires_id=required)
