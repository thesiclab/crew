#!/usr/bin/python3 -I
"""Caller-side build journal and local Boss inbox. Never mounted in a worker."""
import argparse
import contextlib
import csv
from datetime import datetime, timezone
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import statistics
import sys
import tempfile
import time


LABEL = r'[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}'
BUILD_ID = rf'({LABEL})-[0-9]{{8}}-[0-9]{{6}}-crew-b[1-9][0-9]{{0,1}}-[0-9]+'
EPISODE_ID = r'[0-9a-f]{64}'
PR = r'https://github\.com/[A-Za-z0-9_-]+/(?!\.{1,2}/)[A-Za-z0-9._-]+/pull/[1-9][0-9]*'
TRANSITIONS = {
    'running': {'landed', 'failed'},
    'landed': {'reviewing', 'pr-open', 'merged', 'set-aside'},
    'reviewing': {'pr-open', 'merged', 'set-aside'},
    'pr-open': {'merged', 'set-aside'},
    'failed': {'set-aside'},
    'merged': set(), 'set-aside': set(),
}
CLOSED = {'merged', 'set-aside'}
STAGING, MODEL, COLLECTION, VERIFY = PHASES = ('staging', 'model working', 'collecting the patch', 'checking the patch')
POLL_SECONDS = 30
MONITOR_MAX_AGE = 90
NANO = 10 ** 9
HISTORY = ('build_id', 'finished_at', 'label', 'slot', 'repo', 'spec_bytes', 'files', 'seconds', 'exit')
INBOX = '.boss-inbox'


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def clean(value):
    return ''.join(c if c.isprintable() else '?' for c in str(value))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def directory(path, *, private=True):
    owner = os.geteuid()
    # Walk from the root so each inspected entry is already protected from
    # replacement by another user. Sticky shared parents protect owned entries.
    require(path.is_absolute() and '..' not in path.parts, f'unsafe directory: {clean(path)}')
    for ancestor in reversed(path.parents):
        st = ancestor.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, owner)
                and (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX),
                f'unsafe directory ancestor: {clean(ancestor)}')
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == owner
            and not st.st_mode & (0o077 if private else 0o022), f'unsafe directory: {clean(path)}')


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def make_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)


def read_text(path, cap=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'r', encoding='utf-8', errors='replace') as f:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                and not st.st_mode & 0o077, f'unsafe file: {clean(path)}')
        data = f.read(cap + 1)
        require(len(data) <= cap, f'oversized file: {clean(path)}')
        return data


def write_text(path, text, *, durable=True):
    fd, tmp = tempfile.mkstemp(prefix='.crew-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
            if durable:
                f.flush()
                os.fsync(f.fileno())
        os.replace(tmp, path)
        if durable:
            sync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def read_json(path):
    return json.loads(read_text(path))


def write_json(path, data, *, durable=True):
    write_text(path, json.dumps(data) + '\n', durable=durable)


@contextlib.contextmanager
def locked(path, *, shared=False):
    # Lock the stable directory inode. Status can take a shared lock without
    # creating lock files; separate build attempts do not contend on samples.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def boot_id():
    try:
        return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    except (FileNotFoundError, PermissionError):
        return None  # Restricted procfs can still expose caller PID and start time.


def process_start(pid):
    try:
        parts = Path(f'/proc/{pid}/stat').read_text().rpartition(') ')[2].split()
        return parts[19] if parts[0] not in ('Z', 'X') else None
    except (FileNotFoundError, ProcessLookupError):
        return None


def owner_alive(record):
    pid, boot, start = record['owner']
    current_boot = boot_id()
    if boot is not None and current_boot is not None and boot != current_boot:
        return False
    try:
        current_start = process_start(pid)
        if current_start is None:
            return False
        if boot is None or current_boot is None:
            return None
        return current_start == start
    except PermissionError:
        return None


def event(state, detail=''):
    return dict(state=state, at=stamp(), tick=time.monotonic_ns(), boot=boot_id(), detail=detail)


def begin(folder, label, slot, model, source, ref, commit, limit, spec, pid):
    match = re.fullmatch(BUILD_ID, folder.name)
    require(match and match[1] == label, 'invalid build identity')
    start = process_start(pid)
    require(start is not None, 'cannot identify build caller')
    directory(folder.parent.parent, private=False)
    make_dir(folder.parent)
    directory(folder.parent, private=False)
    sync_dir(folder.parent.parent)
    folder.mkdir(mode=0o700)
    sync_dir(folder.parent)
    started = event('running')
    record = dict(label=label, slot=slot, model=model, source=source, ref=ref, commit=commit,
                  limit=limit, spec_bytes=spec.stat().st_size, owner=[pid, started['boot'], start], events=[started])
    write_json(folder / 'phase.json', phase(STAGING, started))
    write_json(folder / 'state.json', record)


def load(folder):
    record = read_json(folder / 'state.json')
    events = record['events']
    require(events[0]['state'] == 'running' and events[-1]['state'] in TRANSITIONS, 'invalid build state')
    return record


def phase(name, marker, sample=None):
    return dict(step=name, tick=marker['tick'], at=marker['at'], monitor=sample)


def last_phase(folder):
    return read_json(folder / 'phase.json')


def save_phase(folder, data):
    write_json(folder / 'phase.json', data, durable=False)


def broker_update(folder, packet):
    """Consume only the dedicated broker descriptor, never an artifact stream."""
    directory(folder)
    with locked(folder):
        record = load(folder)
        if record['events'][-1]['state'] != 'running':
            return
        current = last_phase(folder)
        if packet is None:
            if current['monitor'] is not None:
                current['monitor'] = None
                save_phase(folder, current)
            return
        name, tick, at, monitor = (packet[key] for key in ('step', 'tick', 'at', 'monitor'))
        started = record['events'][0]
        now = time.monotonic_ns()
        require(name in (MODEL, COLLECTION) and type(tick) is int and isinstance(at, str)
                and packet['boot'] == started['boot'] and started['tick'] <= tick <= now
                and (monitor is None or type(monitor) is int and tick <= monitor <= now), 'invalid broker phase')
        if PHASES.index(name) < PHASES.index(current['step']):
            return
        if name == current['step']:
            require((tick, at) == (current['tick'], current['at']), 'broker changed an existing phase marker')
            if monitor is None or (current['monitor'] is not None and monitor <= current['monitor']):
                return
            current['monitor'] = monitor
        else:
            require(tick >= current['tick'], 'broker phase predates earlier progress')
            current = phase(name, packet, monitor)
        save_phase(folder, current)


def caller_verify(folder):
    directory(folder)
    with locked(folder):
        record = load(folder)
        if record['events'][-1]['state'] == 'running':
            save_phase(folder, phase(VERIFY, event('running')))


def transition(folder, state, detail='', *, result=None):
    directory(folder)
    with locked(folder):
        record = load(folder)
        events = record['events']
        current = events[-1]['state']
        abandoned = (current == 'running' and state == 'set-aside' and owner_alive(record) is False)
        require(state in TRANSITIONS[current] or abandoned, f'cannot change {folder.name} from {current} to {state}')
        change = event(state, detail)
        if result is not None:
            change.update(result)
        events.append(change)
        write_json(folder / 'state.json', record)


def folders(root):
    try:
        directory(root, private=False)
    except FileNotFoundError:
        return
    yield from sorted(p for p in root.iterdir() if re.fullmatch(BUILD_ID, p.name))


def tracked(root, errors):
    for folder in folders(root):
        try:
            directory(folder)
            record = load(folder)
            yield folder, record
        except FileNotFoundError:
            continue  # Older raw builds may have only meta.txt.
        except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError):
            errors.append(folder.name)


def find(root, name):
    require(re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9._-]{0,179}', name), 'invalid build label or ID')
    matches = []
    for folder, record in tracked(root, []):
        if folder.name == name:
            return folder, record
        if record['events'][-1]['state'] not in CLOSED and record['label'].startswith(name):
            matches.append((folder, record))
    require(matches, f'no tracked build matches {name}')
    require(len(matches) == 1, 'ambiguous label; use the full build ID: ' + ', '.join(p.name for p, _ in matches))
    return matches[0]


def history(root):
    try:
        data = read_text(root / 'history.tsv', cap=64 << 20)
    except FileNotFoundError:
        return {}
    reader = csv.DictReader(io.StringIO(data), delimiter='\t')
    require(tuple(reader.fieldnames or ()) == HISTORY, 'invalid history header')
    return {row['build_id']: row for row in reader}


def history_row(folder):
    directory(folder)
    try:
        record = load(folder)
    except FileNotFoundError:
        # Portable pre-Tracker builds have trusted wrapper metadata, but no
        # phase evidence. Their artifact timestamp is for backfill only.
        meta = folder / 'meta.txt'
        fields = dict(line.split(': ', 1) for line in read_text(meta).splitlines() if ': ' in line)
        outcome = re.fullmatch(r'(\d+)\s+patch step exit: \d+\s+seconds: (\d+)', fields.get('build exit', ''))
        files = re.match(r'\d+', fields.get('files', ''))
        if not outcome or not files or 'src' not in fields or 'crew set' not in fields:
            return None
        return (folder.name, datetime.fromtimestamp(meta.stat().st_mtime, timezone.utc).isoformat(),
                re.fullmatch(BUILD_ID, folder.name)[1], fields['crew set'], clean(Path(fields['src']).name),
                (folder / 'spec.md').stat().st_size, files[0], outcome[2], outcome[1])
    finish = next((row for row in record['events'] if 'exit' in row), None)
    if finish is not None:
        return (folder.name, finish['at'], record['label'], record['slot'], clean(Path(record['source']).name),
                record['spec_bytes'], finish['files'], finish['seconds'], finish['exit'])


def record_history(root, candidates):
    directory(root, private=False)
    with locked(root):
        rows = history(root)
        new = []
        for folder in candidates:
            if folder.name not in rows:
                try:
                    row = history_row(folder)
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    continue
                if row is not None:
                    new.append(row)
        if new:
            out = io.StringIO()
            writer = csv.writer(out, delimiter='\t', lineterminator='\n')
            writer.writerow(HISTORY)
            writer.writerows([row[key] for key in HISTORY] for row in rows.values())
            writer.writerows(new)
            write_text(root / 'history.tsv', out.getvalue())
        return len(new)


def estimate(rows, record, age):
    repo, size = clean(Path(record['source']).name), record['spec_bytes']
    successful = [(row['repo'], int(row['spec_bytes']), int(row['seconds'])) for row in rows if row['exit'] == '0']
    same = [(n, seconds) for project, n, seconds in successful if project == repo]
    similar = [seconds for n, seconds in same if size <= 2 * n and n <= 2 * size]
    if len(similar) >= 3:
        values, basis = similar, 'same repo and similar spec size'
    elif len(same) >= 3:
        values, basis = [seconds for _, seconds in same], 'same repo'
    else:
        values, basis = [seconds for _, _, seconds in successful], 'all builds'
    if not values:
        return 'estimate unavailable (no successful builds)'
    median = statistics.median(values)
    low, high = statistics.quantiles(values, n=4, method='inclusive')[::2] if len(values) > 1 else (median, median)
    estimate_text = f'{low / 60:.1f}–{high / 60:.1f} min (median {median / 60:.1f} min; {len(values)} from {basis})'
    if age is None:
        return estimate_text
    if age > high:
        return f'{estimate_text}; over by {(age - high) / 60:.1f} min'
    return f'{estimate_text}; {max(0, low - age) / 60:.1f}–{(high - age) / 60:.1f} min left'


def elapsed(start, end):
    if start['boot'] == end['boot'] and end['tick'] >= start['tick']:
        return (end['tick'] - start['tick']) // NANO
    return None


def boss_snapshot(folder, record, stale_seconds):
    events = record['events']
    start, tracker_state = events[0], events[-1]
    finished = next((row for row in events if row['state'] != 'running'), None)
    try:
        current = last_phase(folder)
        step, tick, at, monitor = (current[k] for k in ('step', 'tick', 'at', 'monitor'))
        require(step in PHASES and type(tick) is int and tick >= start['tick'] and isinstance(at, str)
                and (monitor is None or type(monitor) is int and monitor >= tick), 'invalid phase record')
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        step = tick = at = monitor = None
    now = time.monotonic_ns()  # Read after the snapshot, never before a concurrent sample.
    end = finished or dict(tick=now, boot=boot_id())
    age = elapsed(dict(tick=tick, boot=start['boot']), end) if tick is not None else None
    monitor_age = (now - monitor) / NANO if monitor is not None and not finished and age is not None else None
    fresh = monitor_age is not None and 0 <= monitor_age <= MONITOR_MAX_AGE
    alive = None if finished else owner_alive(record)
    episode = None
    if finished:
        state, reason = 'terminal', 'tracker_finished'
    elif alive is not True:
        state, reason = 'unknown', 'caller_unconfirmed'
    elif age is None:
        state, reason = 'unknown', 'phase_unconfirmed'
    elif step in (MODEL, COLLECTION) and not fresh:
        state, reason = 'unknown', 'no_recent_broker_observation'
    elif age < stale_seconds:
        state, reason = 'active', 'recent_phase_change'
    elif step in (MODEL, COLLECTION):
        state, reason = 'stalled', 'unchanged_phase_with_live_broker'
        identity = [folder.name, start['boot'], start['tick'], step, tick]
        episode = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    else:
        state, reason = 'unknown', 'no_recent_broker_observation'
    return dict(build_id=folder.name, label=record['label'], slot=record['slot'], started_at=start['at'],
                tracker_state=tracker_state['state'], tracker_state_at=tracker_state['at'], state=state, reason=reason,
                step=step, last_progress_at=at, seconds_since_progress=age, owner_alive=alive,
                monitor_age_seconds=monitor_age, episode_id=episode)


def inbox_path(root, *, create=False):
    directory(root, private=False)
    inbox = root / INBOX
    if create:
        make_dir(inbox)
    directory(inbox)
    if create:
        # Also cover a previous creator dying just after mkdir.
        sync_dir(root)
    return inbox


def enqueue(root, folder, record, stale_seconds):
    inbox = inbox_path(root, create=True)
    with locked(inbox):
        row = boss_snapshot(folder, record, stale_seconds)
        if row['episode_id'] is None:
            return row, False
        path = inbox / (row['episode_id'] + '.json')
        try:
            existing = read_json(path)
        except FileNotFoundError:
            question = (f"Continue build {row['build_id']}, or stop and restart it manually?")
            write_json(path, dict(**row, queued_at=stamp(), question=question, decision=None))
            return row, True
        require(existing['build_id'] == row['build_id'] and existing['episode_id'] == row['episode_id'],
                'inbox entry identity mismatch')
        # If a previous check died after rename, commit the directory entry now.
        sync_dir(inbox)
        return row, False


def boss_report(root, stale_seconds, *, check=False):
    errors, builds, queued = [], [], 0
    for folder in folders(root):
        try:
            directory(folder)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            errors.append(folder.name)
            continue
        with locked(folder, shared=not check):
            try:
                # Phase writers and terminal transitions share this lock.
                record = load(folder)
                row = boss_snapshot(folder, record, stale_seconds)
            except FileNotFoundError:
                continue  # No Tracker record (for example, a pre-Tracker build).
            except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError):
                errors.append(folder.name)
                continue
            if check and row['episode_id']:
                row, added = enqueue(root, folder, record, stale_seconds)
                queued += added
        builds.append(row)
    return dict(version=1, mode='check' if check else 'status', checked_at=stamp(), stale_seconds=stale_seconds,
                builds=builds, queued_questions=queued, unreadable_builds=errors)


def inbox_items(root):
    try:
        inbox = inbox_path(root)
    except FileNotFoundError:
        return []
    with locked(inbox, shared=True):
        items = [read_json(path) for path in inbox.iterdir() if re.fullmatch(EPISODE_ID, path.stem)
                 and path.suffix == '.json']
    return sorted(items, key=lambda item: (item['queued_at'], item['episode_id']))


def decide(root, build, episode, decision):
    require(re.fullmatch(BUILD_ID, build) and re.fullmatch(EPISODE_ID, episode), 'use exact build and episode IDs')
    inbox = inbox_path(root)
    with locked(inbox):
        path = inbox / (episode + '.json')
        item = read_json(path)
        require((item['build_id'], item['episode_id']) == (build, episode), 'inbox entry identity mismatch')
        require(item['decision'] is None, 'this question already has an operator decision')
        item.update(decision=decision, decided_at=stamp())
        write_json(path, item)


def status(root, name):
    try:
        directory(root, private=False)
    except FileNotFoundError:
        print('Open builds:\n(none)')
        if name is not None:
            raise ValueError(f'no tracked build matches {name}')
        return
    try:
        rows = history(root).values()
    except (OSError, ValueError, csv.Error) as exc:
        print(f'crew: timing history unavailable: {clean(exc)}', file=sys.stderr)
        rows = ()
    errors = []
    if name is None:
        print('Open builds:')
        records = [(folder, record) for folder, record in tracked(root, errors)
                   if record['events'][-1]['state'] not in CLOSED]
        if not records:
            print('(none)')
    else:
        records = [find(root, name)]
    for folder, record in records:
        with locked(folder, shared=True):
            record = load(folder)
            row = boss_snapshot(folder, record, 900)
        events = record['events']
        finish = next((change for change in events if change['state'] != 'running'), None)
        age = elapsed(events[0], finish or dict(boot=boot_id(), tick=time.monotonic_ns()))
        state = row['tracker_state']
        if state == 'running' and row['owner_alive'] is False:
            state = 'interrupted'
        duration = f'{age}s' if age is not None else 'unknown elapsed'
        print(f"{folder.name}  {state}  {row['step'] or '-'}  {duration}")
        if state == 'running':
            print('  ' + estimate(rows, record, age))
        if name is not None:
            print(f'Artifacts: {clean(folder)}')
            for key in ('model', 'source', 'ref', 'commit', 'slot', 'limit'):
                print(f'{key}: {clean(record[key] or "(default)")}')
            if finish and 'files' in finish:
                print(f"files changed: {finish['files']}; exit: {finish['exit']}")
            print('State history:')
            for change in events:
                print(f"  {change['at']} {change['state']} {clean(change['detail'])}".rstrip())
    for build in errors:
        print(f'crew: unreadable record: {build}', file=sys.stderr)


def positive(value):
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError('expected positive seconds')
    return n


def main(argv):
    os.umask(0o077)
    root = Path.home().resolve() / 'builds'
    if argv[:1] in (['_begin'], ['_verify'], ['_finish']):
        verb, output, *args = argv
        folder = Path(output)
        require(folder.parent == root and re.fullmatch(BUILD_ID, folder.name), 'invalid build output directory')
        if verb == '_begin':
            begin(folder, *args[:-2], Path(args[-2]), int(args[-1]))
        else:
            directory(root, private=False)
            directory(folder)
            if verb == '_verify':
                caller_verify(folder)
            else:
                rc, files = map(int, args)
                record = load(folder)
                seconds = elapsed(record['events'][0], dict(tick=time.monotonic_ns(), boot=boot_id()))
                transition(folder, 'failed' if rc else 'landed', result=dict(exit=rc, files=files, seconds=seconds))
                try:
                    record_history(root, [folder])
                except (OSError, ValueError, csv.Error) as exc:
                    print(f'crew: history update failed; use crew history --backfill: {clean(exc)}', file=sys.stderr)
        return

    parser = argparse.ArgumentParser(prog='crew')
    commands = parser.add_subparsers(dest='verb', required=True)
    commands.add_parser('status').add_argument('build', nargs='?')
    commands.add_parser('history').add_argument('--backfill', action='store_true', required=True)
    for verb, states in [('mark', ('reviewing', 'pr-open')), ('close', ('merged', 'set-aside'))]:
        command = commands.add_parser(verb)
        command.add_argument('build')
        command.add_argument('state', choices=states)
        command.add_argument('detail', nargs='?')
    boss = commands.add_parser('boss').add_subparsers(dest='action', required=True)
    for action in ('status', 'check'):
        boss.add_parser(action).add_argument('--stale-seconds', type=positive, default=900)
    boss.add_parser('inbox')
    answer = boss.add_parser('decide')
    answer.add_argument('build_id')
    answer.add_argument('episode_id')
    answer.add_argument('decision', choices=('continue', 'manual-stop-restart'))
    opts = parser.parse_args(argv)
    if opts.verb == 'boss':
        if opts.action in ('status', 'check'):
            print(json.dumps(boss_report(root, opts.stale_seconds, check=opts.action == 'check')))
        elif opts.action == 'inbox':
            print(json.dumps(inbox_items(root), indent=2))
        else:
            decide(root, opts.build_id, opts.episode_id, opts.decision)
            print('Decision recorded locally. No build action was taken.')
    elif opts.verb == 'status':
        status(root, opts.build)
    elif opts.verb == 'history':
        try:
            directory(root, private=False)
        except FileNotFoundError:
            count = 0
        else:
            count = record_history(root, folders(root))
        print(f'Added {count} builds to history.tsv')
    else:
        detail = opts.detail or ''
        if opts.state in ('pr-open', 'merged'):
            require(len(detail) <= 250 and re.fullmatch(PR, detail), 'expected an HTTPS GitHub pull-request URL')
        elif opts.state == 'set-aside':
            require(0 < len(detail.strip()) <= len(detail) <= 200 and detail.isprintable(),
                    'set-aside requires a printable reason of 1–200 characters')
        else:
            require(opts.detail is None, 'reviewing takes no detail')
        folder, _ = find(root, opts.build)
        transition(folder, opts.state, detail)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError, csv.Error) as exc:
        sys.exit(f'crew: {clean(exc)}')
