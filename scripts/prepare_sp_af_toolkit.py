"""Fetch and hash-lock the optional, separately licensed SP single-point detection snapshot."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = 'https://github.com/South-Bridge/z8-single-point-subject-detection'
TAG = 'v36-lite'
EXPECTED_COMMIT = 'f1f6ac97fc7eff3b04bfbce72c23597a351f88f0'
LOCK = ROOT / 'vendor/SP-z8-spd-v36lite.lock.json'
OUTPUT = ROOT / 'vendor/SP-z8-spd-v36lite'
LICENSE = 'GPL-3.0-only'
FILES = (
    'LICENSE',
    'NOTICE',
    'data/af0447-spans-lite.json',
    'data/af0447-spans.json',
    'data/arena_v35.bin',
    'data/core-hooks.json',
    'data/core-lite-hooks.json',
    'data/core.bin',
    'data/core_lite.bin',
    'data/patches-lite.json',
    'data/patches.json',
    'docs/01-mechanism.md',
    'docs/02-build.md',
    'docs/03-merge-with-NFP.md',
    'docs/04-test-record.md',
    'docs/05-known-issues.md',
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_path(name):
    relative = PurePosixPath(name)
    if relative.is_absolute() or '..' in relative.parts or '\\' in name or ':' in name:
        raise ValueError(f'unsafe snapshot path {name!r}')
    return relative


def verify(lock_path=LOCK, output=OUTPUT):
    """Check the unpacked snapshot against the lock; never touches the network."""
    metadata = json.loads(lock_path.read_text(encoding='utf-8'))
    if metadata['source_commit'] != EXPECTED_COMMIT:
        raise ValueError('locked upstream commit differs from the pinned snapshot')
    missing = sorted(name for name in metadata['files'] if not (output / name).is_file())
    if missing:
        raise ValueError('snapshot files are missing: ' + ', '.join(missing))
    for name, row in metadata['files'].items():
        checked_path(name)
        payload = (output / name).read_bytes()
        if len(payload) != row['bytes'] or sha(payload) != row['sha256']:
            raise ValueError(f'upstream snapshot file differs: {name}')
    return len(metadata['files'])


def fetch(repository=REPOSITORY):
    """Shallow-clone the pinned tag, hash every locked file, write the lock and unpack."""
    if OUTPUT.exists() or OUTPUT.is_symlink():
        raise FileExistsError(OUTPUT)
    with tempfile.TemporaryDirectory(dir=OUTPUT.parent) as temp:
        clone = Path(temp) / 'clone'
        subprocess.run(['git', 'clone', '--depth', '1', '--branch', TAG, repository, str(clone)],
                       check=True, capture_output=True, text=True)
        commit = subprocess.run(['git', '-C', str(clone), 'rev-parse', f'{TAG}^{{commit}}'],
                                check=True, capture_output=True, text=True).stdout.strip()
        if commit != EXPECTED_COMMIT:
            raise ValueError(f'upstream tag {TAG} resolves to {commit}, expected {EXPECTED_COMMIT}')
        entries = {}
        staged = Path(temp) / OUTPUT.name
        for name in FILES:
            relative = checked_path(name)
            payload = (clone / relative).read_bytes()
            entries[name] = dict(sha256=sha(payload), bytes=len(payload))
            path = staged / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        lock = {
            'schema': 'fenestra.sp-af-upstream/v1',
            'repository': repository,
            'source_commit': commit,
            'release_tag': TAG,
            'license': LICENSE,
            'files': entries,
        }
        lock_data = (json.dumps(lock, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
        staged.joinpath('FENESTRA-PROVENANCE.json').write_bytes(lock_data)
        staged.rename(OUTPUT)
        LOCK.write_bytes(lock_data)
    return verify()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', nargs='?', const=REPOSITORY, default=None, metavar='URL',
                        help='shallow-clone the pinned tag and rebuild the lock; the default URL is the pinned repository')
    args = parser.parse_args()
    if args.fetch is None:
        count = verify()
        print(f'PASS: {count} verified files in {OUTPUT.relative_to(ROOT)}')
        return
    count = fetch(args.fetch)
    print(f'Installed {count} verified files in {OUTPUT.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
