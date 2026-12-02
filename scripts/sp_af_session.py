#!/usr/bin/env python3
"""Run one z8-qemu native session (stock tools/run_native.py, unmodified) with a
patched MAIN pin and a virtual card, and collect sp_af smoke evidence through
the session's own qtest channel.

The stock runner executes at import time under a redirected argv (the same
mechanism as z8-qemu/.local/run_patched_native.py). Two read-only hooks are
added by subclassing full_guest.Guest; no tracked z8-qemu file changes and no
guest memory is ever written:

* read_bytes: whenever the runner takes its periodic UI sample, the 12 bytes
  at the gap address are read too, so the evidence carries a time line of when
  the three words appeared and whether they stayed.
* check: at the first final check (VM stopped, end of session) every record of
  the sp_af plan is read back from its target address and compared with the
  bytes the loader was supposed to apply, and the three gap words are read.

The session ends by itself once the firmware has been shooting-ready for
--hold-virtual virtual seconds, or at --seconds wall seconds. No button is
ever queued.

The z8-qemu checkout (tools/ modules, .local firmware, emulator build and the
optional trace plugin) is selected with --z8-qemu; the default assumes this
repository sits beside it under the same parent checkout.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import time
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_Z8_QEMU = Path(__file__).resolve().parents[3] / 'z8-qemu'

UI_CONTROL = 0xa03228fa4          # the runner's own periodic sample address
GAP = 0xa03d49d04                 # sp_af marker + photo mask + video mask
GAP_WORDS = 3
FIRMWARE_BASE = 0x40160000        # MAIN payload load address in the model

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--z8-qemu', type=Path, default=DEFAULT_Z8_QEMU,
                    help='z8-qemu checkout with tools/, .local/firmware, .local/build (default: %(default)s)')
parser.add_argument('--main', type=Path, required=True)
parser.add_argument('--main-sha256', required=True)
parser.add_argument('--card', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--port', type=int, default=0)
parser.add_argument('--seconds', type=int, default=1500, help='wall-second ceiling')
parser.add_argument('--hold-virtual', type=float, default=15.0)
parser.add_argument('--plan', type=Path, required=True, help='sp_af.fnc, decoded for the expected records')
parser.add_argument('--repo', type=Path, default=REPO, help='Fenestra source root, for z8_native_capsule (default: %(default)s)')
parser.add_argument('--gap-expect', default='0x3146415A,0x5F0,0x6F0')
parser.add_argument('--label', default='sp-af')
parser.add_argument('--extra-plan', action='append', default=[], help='LABEL=FNC: extra plan whose code-region HOOK records are read at the end (informational)')
parser.add_argument('--state-probe', action='store_true', help='read the Fenestra core State head fields at the end')
parser.add_argument('--alias-probe', action='store_true', help='also read the primary plan targets through the high alias (+0x9cf600000)')
parser.add_argument('--ram-dump', action='store_true', help='dump the 1 GiB A53 RAM once at the end and search it for names, file heads and record bytes')
parser.add_argument('--wlm-dir', type=Path, help='directory of the card WLMs, for file-head patterns in the RAM search')
parser.add_argument('--trace-calls', help='comma-separated instruction addresses logged by the z8trace plugin (read-only tracing)')
args = parser.parse_args()

local = args.z8_qemu.resolve() / '.local'
tools = str((args.z8_qemu.resolve() / 'tools'))
if tools not in sys.path:
    sys.path.insert(0, tools)
# The z8-qemu runner modules are imported only now, so --z8-qemu is known.
import full_guest                       # noqa: E402
import control                          # noqa: E402

# Expected record targets, decoded with the repository's own capsule decoder.
sys.path.insert(0, str(args.repo / 'host'))
from z8_native_capsule import decode, IMAGE, HOOK  # noqa: E402
capsule = decode(args.plan.read_bytes())
records = [dict(kind='IMAGE' if p.kind == IMAGE else 'HOOK' if p.kind == HOOK else str(p.kind),
                address=p.address, bytes=len(p.new), sha256=hashlib.sha256(p.new).hexdigest(), new_hex=p.new.hex())
           for p in capsule['patches']]
expected_words = [int(v, 0) for v in args.gap_expect.split(',')]
firmware_bytes = args.main.read_bytes()
CODE_BEGIN, CODE_END, ALIAS_DELTA = 0x40200000, 0x41600000, 0x9cf600000
extras = []
for item in args.extra_plan:
    label, path = item.split('=', 1)
    hooks = [p for p in decode(Path(path).read_bytes())['patches'] if p.kind == HOOK and CODE_BEGIN <= p.address < CODE_END]
    extras.append(dict(label=label, path=path, hooks=hooks))
# Fenestra core State head (menu.c at tag cold-retry3-source and at HEAD): anchor and
# setup are two 64-byte FxNativeDescriptor values, then the atomics below.
PAGE_TABLE = 0xa032b50c8
SETUP_ID, PAGE_BYTES, DESCRIPTOR_OFFSET = 0x297, 96, 80
STATE_MAGIC = 0x465a384d
FX_RESULT_NAMES = dict(enumerate(['FX_OK', 'FX_ARGUMENT', 'FX_STATE', 'FX_CAPABILITY', 'FX_BUDGET', 'FX_BUSY', 'FX_STALE',
                                   'FX_TIMEOUT', 'FX_IO', 'FX_BOUNDS', 'FX_INTEGRITY', 'FX_CLOSE', 'FX_EMPTY', 'FX_INTERRUPTED']))

state = dict(timeline=[], first_ready=None, final=None, stopped_by=None, stop_virtual_seconds=None, ready_samples=0)
controls = []
RealControl = control.Control


def make_control(*a, **k):
    instance = RealControl(*a, **k)
    controls.append(instance)
    return instance


control.Control = make_control


def words_of(data):
    return [int.from_bytes(data[i * 4:i * 4 + 4], 'little') for i in range(len(data) // 4)]


class EvidenceGuest(full_guest.Guest):
    def __enter__(self):
        result = super().__enter__()
        state['qemu_enter_wall'] = round(time.monotonic(), 6)
        return result

    def read_bytes(self, address, size):
        data = super().read_bytes(address, size)
        if address == UI_CONTROL:
            try:
                self._gap_sample(data)
            except Exception:  # evidence collection must never break the session
                state.setdefault('timeline_errors', []).append(traceback.format_exc())
        return data

    def _frames(self, name):
        return json.loads(self.qmp.command('qom-get', path='/machine', property=name))['frames']

    def _gap_sample(self, ui_bytes):
        gap = super().read_bytes(GAP, 4 * GAP_WORDS)
        virtual = json.loads(self.qmp.command('qom-get', path='/machine', property='runtime-clock-state'))['virtual_ns'] / 1e9
        row = dict(wall=round(time.monotonic(), 6), virtual_seconds=virtual, words=words_of(gap),
                   ui_mode=int.from_bytes(ui_bytes[4:8], 'little'))
        row.update(raw_frames=self._frames('raw-pipeline-state'), lcd_frames=self._frames('engine1548-scanout-state'),
                   switch_frames=self._frames('native-mcu-switch-state'))
        try:
            stat = os.stat(args.card)
            row['card_mtime_ns'] = stat.st_mtime_ns
            row['card_blocks'] = stat.st_blocks
        except OSError:
            pass
        ready = row['raw_frames'] >= 8 and row['lcd_frames'] >= 8 and row['switch_frames'] > 0 and row['ui_mode'] in (1, 2, 6)
        row['ready'] = bool(ready)
        if ready:
            state['ready_samples'] += 1
            if state['first_ready'] is None:
                state['first_ready'] = virtual
        state['timeline'].append(row)
        # Live file for interactive Step 2 sessions: the current three words, updated per sample.
        try:
            live = self.out / 'sp-af-live.json'
            temporary = live.with_suffix('.tmp')
            temporary.write_text(json.dumps(row) + '\n')
            temporary.replace(live)
        except Exception:
            pass
        if (state['first_ready'] is not None and virtual >= state['first_ready'] + args.hold_virtual
                and state['stopped_by'] is None and controls):
            state['stopped_by'] = 'hold reached'
            state['stop_virtual_seconds'] = virtual
            controls[0].stop.set()

    def ram_search(self):
        """Dump the A53 address space in 1 MiB chunks (skipping holes) and search it on the host."""
        wlm_heads = {}
        if args.wlm_dir:
            for w in sorted(Path(args.wlm_dir).glob('*.wlm')):
                wlm_heads[w.name] = w.read_bytes()[:48]
        patterns = []
        for name in ['sp_af.wlm', 'shared.wlm', 'framing.wlm', 'card_wav.wlm', 'FENESTRA']:
            patterns.append(('UTF-16LE name ' + name, name.encode('utf-16le'), 8))
            patterns.append(('ASCII name ' + name, name.encode('ascii'), 8))
        for name, head in wlm_heads.items():
            patterns.append(('file head ' + name, head, 4))
        for record in records:
            if record['bytes'] <= 64:
                patterns.append((record['kind'] + ' new bytes expected @' + hex(record['address']), bytes.fromhex(record['new_hex']), 16))
        image = next((r for r in records if r['kind'] == 'IMAGE'), None)
        if image:
            blob = bytes.fromhex(image['new_hex'])
            patterns.append(('IMAGE first 64 bytes, expected @' + hex(image['address']), blob[:64], 16))
            patterns.append(('IMAGE bytes 4096..4160', blob[4096:4160], 16))
            patterns.append(('IMAGE bytes 8192..8256', blob[8192:8256], 16))
        patterns.append(('three gap words as 12 bytes', struct.pack('<III', *expected_words), 16))
        patterns.append(('marker word alone', struct.pack('<I', expected_words[0]), 16))
        patterns.append(('Fenestra state magic', struct.pack('<I', STATE_MAGIC), 16))
        found = dict(chunk_bytes=1 << 20, chunks_dumped=0, chunks_failed=[], patterns=[dict(what=w, hits=[]) for w, _, _ in patterns])
        dump = self.out / 'ram-chunk.bin'
        step = 1 << 20
        for base in range(0xA00000000, 0xA40000000, step):
            try:
                self.qmp.command('memsave', val=base, size=step, filename=str(dump))
                data = dump.read_bytes()
                if len(data) != step:
                    raise ValueError('short dump %d' % len(data))
            except Exception as error:
                found['chunks_failed'].append(dict(base=hex(base), error=str(error)[:80]))
                continue
            found['chunks_dumped'] += 1
            for row, (_, pattern, limit) in zip(found['patterns'], patterns):
                if len(row['hits']) >= limit:
                    continue
                start = 0
                while len(row['hits']) < limit:
                    i = data.find(pattern, start)
                    if i < 0:
                        break
                    row['hits'].append(hex(base + i))
                    start = i + 1
        if dump.exists():
            dump.unlink()
        return found

    def collect_final(self):
        """Read every record target and the gap words once, with the VM stopped."""
        out = dict(collected_wall=round(time.monotonic(), 6), gap_address=hex(GAP), records=[])
        out['virtual_seconds'] = json.loads(self.qmp.command('qom-get', path='/machine', property='runtime-clock-state'))['virtual_ns'] / 1e9
        gap = super().read_bytes(GAP, 4 * GAP_WORDS)
        out['gap_hex'] = gap.hex()
        out['gap_words'] = words_of(gap)
        out['gap_matches'] = out['gap_words'] == expected_words
        for record in records:
            address, length = record['address'], record['bytes']
            data = bytearray()
            for offset in range(0, length, 4096):
                data += super().read_bytes(address + offset, min(4096, length - offset))
            data = bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            file_offset = address - FIRMWARE_BASE
            foundation = firmware_bytes[file_offset:file_offset + length] if 0 <= file_offset < len(firmware_bytes) else b''
            row = dict(kind=record['kind'], address=hex(address), bytes=length, sha256=digest, expected_sha256=record['sha256'],
                       matches=digest == record['sha256'], differs_from_foundation=data != foundation)
            if length <= 16:
                row.update(read_hex=data.hex(), expected_hex=record['new_hex'], foundation_hex=foundation.hex())
            out['records'].append(row)
        out['records_total'] = len(records)
        out['records_matching'] = sum(1 for r in out['records'] if r['matches'])
        out['image_records'] = sum(1 for r in out['records'] if r['kind'] == 'IMAGE')
        out['hook_records'] = sum(1 for r in out['records'] if r['kind'] == 'HOOK')
        out['entry'] = hex(capsule['entry'])
        if args.alias_probe:
            # Same virtual addresses through the executable high alias the loader also patches.
            alias = []
            for record in records:
                data = super().read_bytes(record['address'] + ALIAS_DELTA, min(record['bytes'], 4096))
                alias.append(dict(kind=record['kind'], address=hex(record['address'] + ALIAS_DELTA), bytes=len(data),
                                  read_hex=data.hex() if len(data) <= 16 else None,
                                  expected_prefix_hex=record['new_hex'][:32] if record['bytes'] <= 16 else record['new_hex'][:8192],
                                  prefix_matches=data.hex() == record['new_hex'][:2 * len(data)]))
            out['alias'] = alias
            out['alias_prefix_matching'] = sum(1 for r in alias if r['prefix_matches'])
        for extra in extras:
            rows = []
            for p in extra['hooks'][:64]:
                data = super().read_bytes(p.address, len(p.new))
                rows.append(dict(address=hex(p.address), bytes=len(p.new), matches=data == p.new,
                                 read_hex=data.hex() if len(data) <= 16 else None, expected_hex=p.new.hex() if len(p.new) <= 16 else None))
            out.setdefault('extra_plans', []).append(dict(label=extra['label'], path=extra['path'], code_hook_records=len(extra['hooks']),
                                                          read=len(rows), matching=sum(1 for r in rows if r['matches']), records=rows))
        if args.state_probe:
            probe = {}
            # The core publishes its own layout: fx_z8_menu_metadata in the MAIN image.
            meta_at = firmware_bytes.find(struct.pack('<II', STATE_MAGIC, 4))
            if meta_at < 0:
                raise ValueError('fx_z8_menu_metadata not found in the MAIN image')
            meta = struct.unpack_from('<14I', firmware_bytes, meta_at)
            size_state, off_magic, off_phase, off_activation, off_error, off_modules, off_workers, off_services, \
                off_management, off_bus, off_ui = meta[2:13]
            smeta = struct.unpack_from('<9I', firmware_bytes, meta_at + 14 * 4)
            probe['metadata_address'] = hex(FIRMWARE_BASE + meta_at)
            probe['sizeof_state'] = size_state
            if smeta[0] != 0x46585338:
                raise ValueError('fx_z8_startup_metadata not where expected')
            table = super().read_bytes(PAGE_TABLE, 7 * 8)
            roots = [struct.unpack_from('<Q', table, i * 8)[0] for i in range(7)]
            probe['page_table_roots'] = [hex(v) for v in roots]
            if roots[2]:
                page = roots[2] + SETUP_ID * PAGE_BYTES
                descriptor = struct.unpack_from('<Q', super().read_bytes(page + DESCRIPTOR_OFFSET, 8))[0]
                probe['setup_page'] = hex(page)
                probe['setup_descriptor'] = hex(descriptor)
                # The published descriptor is &s->setup (anchor + 64); fall back to &s->anchor.
                for delta in (64, 0):
                    candidate = descriptor - delta
                    if not (0xA00000000 <= candidate < 0xA40000000 - size_state) or candidate % 8:
                        continue
                    raw = super().read_bytes(candidate, min(size_state, 0x10000))
                    if struct.unpack_from('<I', raw, off_magic)[0] != STATE_MAGIC:
                        continue
                    probe['state'] = hex(candidate)
                    probe['published_form'] = '&s->setup' if delta else '&s->anchor'
                    probe['anchor_header_rows_events'] = [hex(v) for v in struct.unpack_from('<3Q', raw, 8)]
                    probe['anchor_ok'] = probe['anchor_header_rows_events'] == ['0x43d595c8', '0x43d596d8', '0x43d59e68']
                    u32 = lambda o: struct.unpack_from('<I', raw, o)[0]
                    u64 = lambda o: struct.unpack_from('<Q', raw, o)[0]
                    fields = dict(installed=u32(off_magic + 4), installation=u32(off_magic + 8), installation_step=u32(off_magic + 12),
                                  activation=u32(off_activation), phase=u32(off_phase), error=u32(off_error), shutdown=u32(off_error + 4), retry=u32(off_error + 8),
                                  modules=u32(off_modules), workers=hex(u64(off_workers)), services=hex(u64(off_services)),
                                  management=hex(u64(off_management)), bus=hex(u64(off_bus)), ui=hex(u64(off_ui)))
                    fields['error_name'] = FX_RESULT_NAMES.get(fields['error'], str(fields['error']))
                    probe['fields'] = fields
                    so = smeta[2]
                    startup = dict(state_offset=hex(so), phase=u32(so + smeta[3]), desired=u32(so + smeta[4]), error=u32(so + smeta[5]),
                                   shutdown_done=u32(so + smeta[6]), flag_known=u32(so + smeta[7]), startup_files_native_error=u32(smeta[8]))
                    startup['error_name'] = FX_RESULT_NAMES.get(startup['error'], str(startup['error']))
                    startup['native_error_name'] = FX_RESULT_NAMES.get(startup['startup_files_native_error'], str(startup['startup_files_native_error']))
                    probe['startup'] = startup
                    probe['state_words_from_magic'] = raw[off_magic:off_magic + 96].hex()
                    break
            out['state_probe'] = probe
        if args.ram_dump:
            try:
                out['ram_dump'] = self.ram_search()
            except Exception:
                out['ram_dump'] = dict(error=traceback.format_exc())

        return out


original_check = full_guest.Guest.check
original_exit = full_guest.Guest.__exit__


def patched_check(self, name, condition):
    # The runner's serial peers call check() for every SPI batch during boot;
    # the first of those is taken as a baseline snapshot (loader not yet run).
    if not name.startswith('native run') and state.get('early') is None:
        try:
            state['early'] = self.collect_final()
            state['early']['snapshot'] = 'first runner check, early boot'
        except Exception:
            state['early'] = dict(error=traceback.format_exc())
    # The two 'native run ...' checks are the runner's final checks, VM stopped.
    if name.startswith('native run') and state['final'] is None:
        try:
            state['final'] = self.collect_final()
            state['final']['snapshot'] = 'final runner check, VM stopped'
        except Exception:
            state['final'] = dict(error=traceback.format_exc())
        write_evidence(self)
    return original_check(self, name, condition)


def write_evidence(self):
    try:
        (self.out / 'sp-af-evidence.json').write_text(json.dumps(dict(
            label=args.label, card=str(args.card), main_sha256=args.main_sha256, plan=str(args.plan),
            expected_gap_words=[hex(v) for v in expected_words], first_ready_virtual_seconds=state['first_ready'],
            ready_samples=state['ready_samples'], stopped_by=state.get('stopped_by'),
            stop_virtual_seconds=state.get('stop_virtual_seconds'), timeline_errors=state.get('timeline_errors', []),
            early=state.get('early'), final=state['final'], timeline=state['timeline']), indent=1) + '\n')
    except Exception:
        state['write_error'] = traceback.format_exc()


def patched_exit(self, kind, error, tb):
    # Always leave the complete time line on disk; collect once more only if the
    # final checks never ran (VM may still be running in that case).
    if state['final'] is None and self.proc is not None and self.proc.poll() is None and self.qmp is not None:
        try:
            state['final'] = self.collect_final()
            state['final']['snapshot'] = '__exit__ safety net (VM may be running)'
        except Exception:
            state['final'] = dict(error=traceback.format_exc())
    write_evidence(self)
    return original_exit(self, kind, error, tb)


full_guest.Guest.check = patched_check
full_guest.Guest.__exit__ = patched_exit
full_guest.Guest = EvidenceGuest

argv = ['run_native.py', '--firmware', str(args.main), '--mcu', str(local / 'firmware/EX.bi'),
        '--qemu', str(local / 'build/qemu-system-aarch64'), '--raw', str(local / 'liveview.raw'),
        '--output', str(args.output), '--card', str(args.card), '--experimental-main-sha256', args.main_sha256,
        '--seconds', str(args.seconds)]
if args.port:
    argv += ['--port', str(args.port), '--native-controls']
if args.trace_calls:
    argv += ['--trace-plugin', str(local / 'plugins/libz8trace.so'), '--trace-limit', '200000', '--trace-per-site', '200000']
    for address in args.trace_calls.split(','):
        argv += ['--trace-call', address]
sys.argv = argv
failure = None
started = time.monotonic()
state['driver_import_wall'] = round(started, 6)
try:
    import run_native  # noqa: F401  executes the whole session at import time
except BaseException:
    failure = traceback.format_exc()

result_path = args.output / 'result.json'
summary = dict(label=args.label, output=str(args.output), card=str(args.card), main_sha256=args.main_sha256,
               z8_qemu=str(args.z8_qemu), wall_seconds=round(time.monotonic() - started, 1), import_failure=failure,
               driver_import_wall=state.get('driver_import_wall'), qemu_enter_wall=state.get('qemu_enter_wall'))
mtimes = [(r['virtual_seconds'], r['card_mtime_ns']) for r in state['timeline'] if 'card_mtime_ns' in r]
if mtimes:
    first = mtimes[0][1]
    changed = next(((v, m) for v, m in mtimes if m != first), None)
    summary['card_first_write'] = dict(before_ns=first, at_virtual_seconds=changed[0] if changed else None,
                                       after_ns=changed[1] if changed else None)
if result_path.exists():
    result = json.loads(result_path.read_text())
    checks = [c.get('passed') for c in result.get('checks', [])]
    samples = result.get('native_samples', [])
    summary.update(checks_total=len(checks), checks_failed=sum(1 for c in checks if not c), error=result.get('error'),
                   owned_qemu_stopped=result.get('owned_qemu_stopped'), firmware_sha256=result.get('firmware_sha256'),
                   mcu_sha256=result.get('mcu_sha256'), qemu_sha256=result.get('qemu_sha256'),
                   unexpected_native_stop=result.get('unexpected_native_stop'), qemu_startup_failure=result.get('qemu_startup_failure'),
                   native_powered_down=result.get('native_powered_down'), samples=len(samples),
                   first_ready_virtual_seconds=state['first_ready'], ready_samples=state['ready_samples'],
                   stopped_by=state.get('stopped_by'), stop_virtual_seconds=state.get('stop_virtual_seconds'),
                   last_virtual_seconds=(samples[-1]['runtime-clock-state']['virtual_ns'] / 1e9) if samples else None,
                   last_raw_frames=samples[-1]['raw-pipeline-state']['frames'] if samples else None,
                   last_lcd_frames=samples[-1]['engine1548-scanout-state']['frames'] if samples else None,
                   interactive_inputs=result.get('native_interactive_inputs'))
    final = state.get('final') or {}
    summary.update(gap_words=[hex(v) for v in final.get('gap_words', [])], gap_matches=final.get('gap_matches'),
                   records_total=final.get('records_total'), records_matching=final.get('records_matching'),
                   final_virtual_seconds=final.get('virtual_seconds'), final_error=final.get('error'),
                   early_virtual_seconds=(state.get('early') or {}).get('virtual_seconds'),
                   early_gap_words=[hex(v) for v in (state.get('early') or {}).get('gap_words', [])],
                   early_records_matching=(state.get('early') or {}).get('records_matching'),
                   timeline_points=len(state['timeline']), timeline_errors=len(state.get('timeline_errors', [])),
                   alias_prefix_matching=final.get('alias_prefix_matching'),
                   state_probe=final.get('state_probe'),
                   ram_patterns=final.get('ram_dump'),
                   extra_plans=[dict(label=e['label'], code_hook_records=e['code_hook_records'], read=e['read'], matching=e['matching'],
                                     first_mismatch=next((r for r in e['records'] if not r['matches']), None))
                                for e in final.get('extra_plans', [])],
                   evidence_write_error=state.get('write_error'))
    transitions = []
    previous = None
    for row in state['timeline']:
        key = [hex(v) for v in row['words']]
        if key != previous:
            transitions.append(dict(virtual_seconds=row['virtual_seconds'], words=key, ui_mode=row['ui_mode'], ready=row['ready']))
            previous = key
    summary['gap_transitions'] = transitions
    if state['timeline']:
        summary['timeline_last'] = dict(virtual_seconds=state['timeline'][-1]['virtual_seconds'],
                                        words=[hex(v) for v in state['timeline'][-1]['words']])
    # Frames must grow monotonically while ready; a stall would show a frozen task.
    ready_rows = [r for r in state['timeline'] if r['ready']]
    summary['ready_frames_monotonic'] = all(a['raw_frames'] <= b['raw_frames'] and a['lcd_frames'] <= b['lcd_frames']
                                            for a, b in zip(ready_rows, ready_rows[1:])) if ready_rows else None
if args.output.exists():
    (args.output / 'sp-af-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary, indent=2))
ok = (failure is None and summary.get('checks_total', 0) > 0 and summary.get('checks_failed', 1) == 0
      and summary.get('error') is None and summary.get('owned_qemu_stopped') is True and summary.get('ready_samples', 0) > 0
      and summary.get('gap_matches') is True and summary.get('records_matching') == summary.get('records_total')
      and summary.get('ready_frames_monotonic') is True and not summary.get('timeline_errors'))
print('SP_AF_SESSION_RESULT:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
