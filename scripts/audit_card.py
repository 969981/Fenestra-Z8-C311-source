#!/usr/bin/env python3
"""Read-only audit of a virtual card after a session: fsck -n on a partition
view, z8-qemu's own directory catalog, and a hash comparison of every
FENESTRA/ file against the pre-session receipt from inject_exfat.py. Also
saves a copy of the NIKON001.DSC the firmware writes, if any, next to the
audit output.

The z8-qemu checkout (tools/ modules) is selected with --z8-qemu; the default
assumes this repository sits beside it under the same parent checkout.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_Z8_QEMU = Path(__file__).resolve().parents[3] / 'z8-qemu'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--z8-qemu', type=Path, default=DEFAULT_Z8_QEMU,
                        help='z8-qemu checkout with tools/ (default: %(default)s)')
    parser.add_argument('--card', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, help='pre-session card receipt (inject_exfat.py output)')
    parser.add_argument('--output', type=Path, required=True, help='audit JSON to write')
    args = parser.parse_args()

    tools = str((args.z8_qemu / 'tools').resolve())
    if tools not in sys.path:
        sys.path.insert(0, tools)
    from virtual_recording_card import extents            # noqa: E402
    from inspect_card_volume import catalog               # noqa: E402
    from virtual_exfat_file import VirtualExfatFile       # noqa: E402

    card = args.card
    with card.open('rb') as stream:
        mbr = stream.read(512)
    partition = struct.unpack_from('<I', mbr, 454)[0] * 512
    partition_bytes = struct.unpack_from('<I', mbr, 458)[0] * 512
    audit = dict(schema='sp-af-task9-card-audit/v1', z8_qemu=str(args.z8_qemu), card=str(card),
                 card_bytes=card.stat().st_size, card_allocated_bytes=card.stat().st_blocks * 512,
                 partition_offset=partition)
    view = args.output.with_suffix('.fsck-volume.raw')
    with card.open('rb', buffering=0) as source, view.open('xb') as target:
        target.truncate(partition_bytes)
        for start, end in extents(source, card.stat().st_size):
            first, last = max(start, partition), min(end, partition + partition_bytes)
            while first < last:
                source.seek(first)
                data = source.read(min(last - first, 1024 * 1024))
                target.seek(first - partition)
                target.write(data)
                first += len(data)
    checked = subprocess.run(['fsck.exfat', '-n', str(view)], text=True, capture_output=True)
    view.unlink()
    audit['fsck'] = dict(exit=checked.returncode, output=(checked.stdout + checked.stderr).strip())
    listing = catalog(card, base=partition)
    audit['files'] = listing['files']
    audit['fenestra'] = sorted(r['path'] for r in listing['files'] if r['path'].startswith('FENESTRA/') and not r['directory'])
    audit['created_by_firmware'] = sorted(r['path'] for r in listing['files'] if not r['path'].startswith('FENESTRA') and r['path'] != 'FENESTRA')
    if args.receipt:
        before = json.loads(args.receipt.read_text())
        comparison = {}
        for row in before['sources']:
            name = row['name']
            try:
                reader = VirtualExfatFile(card, 'FENESTRA/' + name)
                try:
                    data = reader.read_at(0, reader.size)
                finally:
                    reader.close()
                digest = hashlib.sha256(data).hexdigest()
                comparison[name] = dict(bytes=len(data), sha256=digest, unchanged=digest == row['sha256'] and len(data) == row['bytes'])
            except ValueError as error:
                comparison[name] = dict(error=str(error), unchanged=False)
        audit['fenestra_vs_before'] = comparison
        audit['fenestra_unchanged'] = all(v['unchanged'] for v in comparison.values()) and \
            sorted(comparison) == sorted(Path(p).name for p in audit['fenestra'])
    for row in listing['files']:
        if row['path'] == 'NIKON001.DSC' and not row['directory']:
            reader = VirtualExfatFile(card, 'NIKON001.DSC')
            try:
                data = reader.read_at(0, reader.size)
            finally:
                reader.close()
            dest = args.output.with_name('NIKON001.DSC.bin')
            dest.write_bytes(data)
            audit['nikon001_dsc'] = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), saved=str(dest), hex=data[:128].hex())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(audit, indent=2) + '\n')
    print(json.dumps({k: v for k, v in audit.items() if k != 'files'}, indent=2))
    print('card file list:')
    for row in listing['files']:
        print(('D ' if row['directory'] else 'F '), row['path'], row['bytes'])
    if checked.returncode != 0 or (args.receipt and not audit['fenestra_unchanged']):
        sys.exit(1)


if __name__ == '__main__':
    main()
