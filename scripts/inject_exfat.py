#!/usr/bin/env python3
"""Put a FENESTRA/ directory of WLM files onto a z8-qemu virtual card.

No mount, no root and no installed tool: this writes the exFAT metadata
(directory entry sets, FAT entries, allocation bitmap) itself, directly into
a sparse copy of the blank 8 GiB MBR/exFAT template that z8-qemu's
tools/make_card.py produced. The layout copies the card the earlier WLM smoke
sessions used (z8-qemu/.local/wlm-card-002.raw, written through exfat-fuse):

  root dir (cluster 4)  : volume label, bitmap, upcase, then FENESTRA entry set
  cluster 5             : FENESTRA/ directory, one 128 KiB cluster, FAT chain
  clusters 6..          : one contiguous run per file, NoFatChain, VDL = length
  FAT                   : 0xFFFFFFFF for every allocated cluster
  bitmap                : one bit per allocated cluster

Layout reference: Microsoft exFAT specification, sections 3 and 7.
Every source is hashed before it is written and read back out of the finished
card through z8-qemu's own exFAT reader afterwards.

The z8-qemu checkout (tools/ modules and the blank template) is selected with
--z8-qemu; the default assumes this repository sits beside it under the same
parent checkout.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_Z8_QEMU = Path(__file__).resolve().parents[3] / 'z8-qemu'

END_OF_CHAIN = 0xFFFFFFFF


def sha256_of(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def name_hash(name):
    """exFAT NameHash (spec 7.4.3): rotate the 16-bit sum right by one and add
    each byte of the upcased UTF-16LE name, low byte first, truncated to 16 bits.

    Verified against three independent writers: fsck.exfat 1.3.2 rejects any
    other variant, and the entries the Nikon firmware itself created on an
    earlier session card (NIKON001.DSC 0x40fe, DCIM 0x4032, NIKON 0xf133,
    Z_8 0xb02a) match this formula exactly."""
    table = UPCASE
    value = 0
    for char in name.upper():
        code = ord(char)
        if 0x8000 <= code:
            raise ValueError('non-BMP name')
        code = table[code] if code < len(table) else code
        for byte in (code & 0xFF, code >> 8):
            value = ((((value << 15) | (value >> 1)) & 0xFFFF) + byte) & 0xFFFF
    return value


def set_checksum(group):
    """16-bit checksum over the whole entry set, bytes 2 and 3 excluded (spec 7.4)."""
    value = 0
    for index, byte in enumerate(group):
        if index in (2, 3):
            continue
        value = (((value >> 1) | ((value & 1) << 15)) + byte) & 0xFFFF
    return value


def entry_set(name, attributes, flags, first_cluster, length):
    """File + Stream + FileName entries (spec 7.4.1 to 7.4.3), zero timestamps."""
    utf16 = name.encode('utf-16le')
    names = [utf16[i:i + 30] for i in range(0, len(utf16), 30)]
    stream = bytearray(32)
    stream[0] = 0xC0
    stream[1] = flags
    stream[3] = len(name)
    struct.pack_into('<H', stream, 4, name_hash(name))
    struct.pack_into('<Q', stream, 8, length)
    struct.pack_into('<I', stream, 20, first_cluster)
    struct.pack_into('<Q', stream, 24, length)
    group = bytearray(32)
    group[0] = 0x85
    group[1] = 1 + len(names)
    struct.pack_into('<H', group, 4, attributes)
    group += stream
    for piece in names:
        entry = bytearray(32)
        entry[0] = 0xC1
        entry[2:2 + len(piece)] = piece
        group += entry
    struct.pack_into('<H', group, 2, set_checksum(group))
    if set_checksum(group) != struct.unpack_from('<H', group, 2)[0]:
        raise AssertionError('entry checksum did not verify')
    return bytes(group)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--z8-qemu', type=Path, default=DEFAULT_Z8_QEMU,
                        help='z8-qemu checkout with tools/ and .local/blank-card.raw (default: %(default)s)')
    parser.add_argument('--template', type=Path, default=None,
                        help='blank card template (default: <z8-qemu>/.local/blank-card.raw)')
    parser.add_argument('--directory', default='FENESTRA')
    parser.add_argument('--source', action='append', type=Path, required=True,
                        help='A .wlm file, or a directory whose *.wlm files are all taken; repeatable')
    parser.add_argument('--card', type=Path, required=True, help='Card image to create (must not exist)')
    parser.add_argument('--receipt', type=Path, required=True, help='Receipt JSON to write')
    args = parser.parse_args()

    # The z8-qemu tools are read-only helpers (card geometry, catalog, reader);
    # they are imported only after --z8-qemu is known.
    sys_z8_tools = str((args.z8_qemu / 'tools').resolve())
    import sys
    if sys_z8_tools not in sys.path:
        sys.path.insert(0, sys_z8_tools)
    from copy_card import copy_card                       # noqa: E402
    from virtual_card import validate as validate_card    # noqa: E402
    from virtual_recording_card import extents            # noqa: E402
    from inspect_card_volume import catalog               # noqa: E402
    from virtual_exfat_file import VirtualExfatFile       # noqa: E402

    global UPCASE
    template = args.template or (args.z8_qemu / '.local/blank-card.raw')
    sources = {}
    for item in args.source:
        files = sorted(item.glob('*.wlm')) if item.is_dir() else [item]
        for file in files:
            if file.name in sources:
                raise SystemExit('duplicate WLM name: ' + file.name)
            sources[file.name] = file.resolve()
    if not sources:
        raise SystemExit('no WLM files selected')
    for name in [*sources, args.directory]:
        if not name or len(name) > 255 or any(c in name for c in '/\\:*?"<>|') or name in ('.', '..'):
            raise SystemExit('unusable exFAT name: ' + repr(name))
    if args.card.exists() or args.receipt.exists():
        raise SystemExit('refusing to overwrite ' + str(args.card) + ' or ' + str(args.receipt))
    if not template.is_file():
        raise SystemExit('blank template card not found: ' + str(template) +
                         ' (run z8-qemu tools/make_card.py first, or pass --template)')

    receipt = dict(schema='sp-af-task9-card/v1', method='direct exFAT metadata write on the blank template',
                   z8_qemu=str(args.z8_qemu), template=str(template), card=str(args.card.resolve()), sources=[])

    # 1. Hash every source before anything is written.
    for name, path in sorted(sources.items()):
        digest = sha256_of(path)
        receipt['sources'].append(dict(name=name, path=str(path), bytes=path.stat().st_size, sha256=digest))
        print(f'source {name:20s} {path.stat().st_size:8d} B  {digest}')

    # 2. Geometry from the template's partition boot sector.
    with template.open('rb') as reader:
        mbr = reader.read(512)
        if mbr[510:] != b'\x55\xaa' or mbr[450] != 7:
            raise SystemExit('template card: expected one MBR exFAT partition')
        partition = struct.unpack_from('<I', mbr, 454)[0] * 512
        partition_bytes = struct.unpack_from('<I', mbr, 458)[0] * 512
        reader.seek(partition)
        boot = reader.read(512)
        if boot[3:11] != b'EXFAT   ' or boot[108] != 9 or boot[109] != 8:
            raise SystemExit('template card: unexpected exFAT geometry')
        fat_offset, fat_length, heap, cluster_count, root = struct.unpack_from('<IIIII', boot, 80)
        cluster = 1 << (boot[108] + boot[109])
        reader.seek(partition + heap * 512)
        heap_head = reader.read(2 * cluster)
        reader.seek(partition + fat_offset * 512)
        fat = bytearray(reader.read(cluster_count * 4 + 8))
        reader.seek(partition + heap * 512 + (root - 2) * cluster)
        root_dir = bytearray(reader.read(cluster))
        # Upcase table: cluster after the bitmap, as the root directory's 0x82 entry says.
        upcase_cluster = struct.unpack_from('<I', root_dir, 96 + 20)[0]
        upcase_length = struct.unpack_from('<Q', root_dir, 96 + 24)[0]
        reader.seek(partition + heap * 512 + (upcase_cluster - 2) * cluster)
        upcase_bytes = reader.read(upcase_length)
    UPCASE = list(struct.unpack('<%dH' % (len(upcase_bytes) // 2), upcase_bytes)) + list(range(0x10000))
    bitmap = bytearray(heap_head[:cluster_count // 8])
    if bitmap[:4] != b'\x07\x00\x00\x00' or any(bitmap[4:]):
        raise SystemExit('template card is not blank: allocation bitmap has unexpected bits')
    if any(fat[5 * 4:]) or struct.unpack_from('<3I', fat, 8) != (END_OF_CHAIN,) * 3:
        raise SystemExit('template card FAT is not blank')
    if any(root_dir[128:]):
        raise SystemExit('template card root directory has entries after the system entries')

    # 3. Lay out the directory and the files after the root directory.
    clusters_per_file = {name: max(1, -(-path.stat().st_size // cluster)) for name, path in sources.items()}
    directory_cluster = root + 1
    first_file_cluster = directory_cluster + 1
    placement = {}
    next_cluster = first_file_cluster
    for name in sorted(sources):
        placement[name] = next_cluster
        next_cluster += clusters_per_file[name]
    last_cluster = next_cluster - 1
    if last_cluster >= cluster_count + 2:
        raise SystemExit('files do not fit the volume')

    # 4. Root directory entry for FENESTRA/, then the directory's own entries.
    root_dir[128:128 + 96] = entry_set(args.directory, 0x0010, 0x01, directory_cluster, cluster)
    directory = bytearray()
    for name in sorted(sources):
        directory += entry_set(name, 0x0020, 0x03, placement[name], sources[name].stat().st_size)
    if len(directory) > cluster:
        raise SystemExit('directory entries need more than one cluster')
    # 5. FAT and allocation bitmap.
    for c in range(2, last_cluster + 1):
        struct.pack_into('<I', fat, c * 4, END_OF_CHAIN)
        bitmap[(c - 2) // 8] |= 1 << ((c - 2) % 8)

    # 6. Sparse copy of the template, then write the metadata and the file bytes.
    args.card.parent.mkdir(parents=True, exist_ok=True)
    copy_card(template, args.card)
    written = []
    with args.card.open('r+b') as card:
        def write(offset, data):
            card.seek(partition + offset)
            card.write(data)
        write(fat_offset * 512, fat[:last_cluster * 4 + 4])
        write(heap * 512, bitmap[:last_cluster // 8 + 1])                 # bitmap lives in cluster 2 = heap start
        write(heap * 512 + (root - 2) * cluster + 128, root_dir[128:128 + 96])
        write(heap * 512 + (directory_cluster - 2) * cluster, directory)
        for name in sorted(sources):
            data = sources[name].read_bytes()
            offset = heap * 512 + (placement[name] - 2) * cluster
            write(offset, data)
            written.append(dict(name=name, first_cluster=placement[name], clusters=clusters_per_file[name],
                                bytes=len(data), partition_offset=offset, sha256=hashlib.sha256(data).hexdigest()))
        card.flush()
    receipt.update(partition_offset=partition, partition_bytes=partition_bytes, cluster_bytes=cluster,
                   root_cluster=root, directory_cluster=directory_cluster, directory_bytes=cluster,
                   first_file_cluster=first_file_cluster, last_cluster=last_cluster,
                   allocated_clusters=last_cluster - 1, files=written,
                   card_bytes=args.card.stat().st_size, card_allocated_bytes=args.card.stat().st_blocks * 512)

    # 7. Validate: run_native.py's own card check, the catalog, fsck, readback hashes.
    validate_card(args.card)
    listing = catalog(args.card, base=partition)
    receipt['catalog'] = listing['files']
    listed = sorted(r['path'] for r in listing['files'] if not r['directory'])
    if listed != sorted(args.directory + '/' + n for n in sources):
        raise SystemExit('catalog lists ' + repr(listed))
    placed = {}
    for name in sorted(sources):
        reader = VirtualExfatFile(args.card, args.directory + '/' + name)
        try:
            data = reader.read_at(0, reader.size)
        finally:
            reader.close()
        expected = next(r for r in receipt['sources'] if r['name'] == name)
        digest = hashlib.sha256(data).hexdigest()
        placed[name] = dict(bytes=len(data), sha256=digest, matches_source=digest == expected['sha256'] and len(data) == expected['bytes'])
        print(f'card    {name:20s} {len(data):8d} B  {digest}  match={placed[name]["matches_source"]}')
    receipt['readback'] = placed
    # fsck on the partition view: extract only the allocated extents into a scratch sparse file.
    view = args.card.with_name(args.card.stem + '-fsck-volume.raw')
    with args.card.open('rb', buffering=0) as source, view.open('xb') as target:
        target.truncate(partition_bytes)
        for start, end in extents(source, args.card.stat().st_size):
            first, last = max(start, partition), min(end, partition + partition_bytes)
            while first < last:
                source.seek(first)
                data = source.read(min(last - first, 1024 * 1024))
                target.seek(first - partition)
                target.write(data)
                first += len(data)
    checked = subprocess.run(['fsck.exfat', '-n', str(view)], text=True, capture_output=True)
    view.unlink()
    receipt['fsck'] = dict(exit=checked.returncode, output=(checked.stdout + checked.stderr).strip())
    print('fsck.exfat -n:', receipt['fsck']['output'].replace('\n', ' | '))
    receipt['all_match'] = all(v['matches_source'] for v in placed.values())
    receipt['built_at'] = time.strftime('%Y-%m-%dT%H:%M:%S%z')
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2) + '\n')
    print('card', args.card, 'allocated', receipt['card_allocated_bytes'],
          'bytes; clusters 2..%d allocated; all files match: %s' % (last_cluster, receipt['all_match']))
    if not receipt['all_match'] or checked.returncode != 0:
        raise SystemExit('card verification failed')


if __name__ == '__main__':
    main()
