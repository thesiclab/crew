#!/usr/bin/python3 -IB
"""Read crew capacity and bounded broker diagnostics. Only --live requests inference."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import uuid

REQUEST = Path('/usr/local/lib/crew-separated/crew-request.py')


def live(lane, model_id=None):
    name = 'doctor-' + uuid.uuid4().hex
    env = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'CREW_'))}
    env.update(GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1', GIT_ALLOW_PROTOCOL='file',
               GIT_AUTHOR_NAME='crew', GIT_AUTHOR_EMAIL='crew@localhost', GIT_COMMITTER_NAME='crew',
               GIT_COMMITTER_EMAIL='crew@localhost')
    with tempfile.TemporaryDirectory(prefix='crew-doctor-') as tmp:
        repo = Path(tmp)
        def git(*args, data=None):
            return subprocess.check_output(['/usr/bin/git', '-C', repo, *args], input=data, env=env,
                                           stderr=subprocess.DEVNULL).strip()
        git('init', '--quiet', '--template=', '-b', 'doctor')
        git('commit', '--quiet', '--allow-empty', '-m', 'diagnostic')
        base = git('rev-parse', 'HEAD').decode()
        spec = repo / 'request.txt'
        spec.write_text('Create one regular non-executable file OK.txt containing exactly OK followed by a newline. No other changes.\n')
        # Compare tree IDs, not the model summary or just its exit status.
        (repo / 'OK.txt').write_bytes(b'OK\n')
        git('add', '--', 'OK.txt')
        expected = git('write-tree')
        git('read-tree', 'HEAD')
        (repo / 'OK.txt').unlink()
        with subprocess.Popen([lane / 'crew', 'build', '--build-only', '--src', repo,
                               '--ref', base, '--spec', spec, '--name', name, '--max-time', '120s',
                               *(['--model-id', model_id] if model_id is not None else [])],
                              cwd=repo, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, start_new_session=True) as job:
            try:
                rc = job.wait(timeout=180)
            except subprocess.TimeoutExpired:
                os.killpg(job.pid, signal.SIGKILL)
                job.wait()
                raise
        if rc:
            return False
        paths = list((Path.home() / 'builds').glob(name + '-*/patch.diff'))
        if len(paths) != 1 or paths[0].resolve() != paths[0]:
            return False
        with os.fdopen(os.open(paths[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or not 0 < st.st_size <= 1024:
                return False
            patch = f.read(1025)
        git('apply', '--cached', '--binary', '-', data=patch)
        return git('write-tree') == expected


def main(lane, upstream, model_id=None):
    status = subprocess.run([lane / 'crew-raw', 'status'], capture_output=True, text=True)
    for line in status.stdout.splitlines():
        if line.startswith('builders: ') or re.fullmatch(r'crew-[rb][1-9][0-9]? (?:free|busy [\w.()_-]+)', line):
            print(line)
    if status.returncode:
        print('FAIL: slot status unavailable')
    probe = subprocess.run([sys.executable, '-IB', REQUEST, 'doctor'], cwd='/', capture_output=True, text=True)
    okay = False
    if probe.returncode:
        print('FAIL: broker diagnostics unavailable')
    else:
        facts = json.loads(probe.stdout)
        shape = facts['unified'] == 1 and facts['other'] == 0
        print(f"{'PASS' if shape else 'FAIL'}: job cgroup: {facts['unified']} unified 0:: line(s); "
              f"{facts['other']} malformed or unsupported line(s); named-v1: {', '.join(facts['named_v1']) or 'none'}")
        okay = shape and status.returncode == 0
    if not upstream:
        print('SKIP: upstream inference (request with --live)')
    if upstream:
        try:
            passed = live(lane, model_id)
        except (OSError, ValueError, subprocess.SubprocessError):
            passed = False
        print(('PASS' if passed else 'FAIL') + ': live scratch build produced the expected OK.txt patch')
        okay = okay and passed
    return 0 if okay else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(prog='crew doctor')
    parser.add_argument('lane', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--model-id', help='model for the explicitly requested live probe')
    args = parser.parse_args()
    if args.model_id is not None and not args.live:
        parser.error('--model-id requires --live')
    try:
        sys.exit(main(args.lane, args.live, args.model_id))
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f'FAIL: doctor unavailable: {exc}')
