#!/usr/bin/python3 -I
"""Typed socket requests. Only the caller opens source checkout paths and result files."""
import array
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import select
import selectors
import signal
import socket
import struct
import subprocess
import stat
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import crew_pool
import crew_tracker

LIB = Path('/usr/local/lib/crew-separated')
RUN = Path('/run/crew-separated')
STATE = RUN / 'state'
JOBS = Path('/var/lib/crew-separated/jobs')
LEDGER = '/var/lib/crew-ledger/rounds.tsv'
CALLER_FILE = Path('/etc/crew/caller.uid')
LIMIT = 32768
# stdout, stderr, partial answer, patch, and patch diagnostics.
STREAM_LIMITS = (4 << 20, 8 << 20, 4 << 20, 64 << 20, 8 << 20)

def caller_uid():
    with os.fdopen(os.open(CALLER_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or st.st_nlink != 1:
            raise ValueError('unsafe caller authorization file')
        raw = f.read(16)
    if not re.fullmatch(rb'[1-9][0-9]{0,9}\n', raw) or int(raw) >= 2**32 - 1:
        raise ValueError('invalid caller UID')
    return int(raw)



def exact(obj, *keys):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise ValueError('unknown or missing request field')


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError('duplicate request field')
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def profile(req, policy):
    exact(req, 'op', 'kind', 'slot', 'model', 'duration', 'sha')
    if any(type(v) is not str for v in req.values()):
        raise ValueError('invalid request type')
    kind, slot = req['kind'], req['slot']
    if kind not in ('codex', 'codex-security', 'judge', 'build') or req['model'] not in policy[kind]:
        raise ValueError('model or profile not admitted')
    role = 'b' if kind == 'build' else 'r'
    number = slot.removeprefix('crew-' + role)
    if number == slot or not crew_pool.allows(crew_pool.active(), role, number):
        raise ValueError('invalid slot')
    if req['duration'] and not re.fullmatch(r'[1-9][0-9]{0,6}[smhd]?', req['duration']):
        raise ValueError('invalid duration')
    if not re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', req['sha']):
        raise ValueError('invalid commit')
    if kind == 'judge':
        return 'crew-job-j1'
    return 'crew-job-' + ('s' if kind == 'codex-security' else role) + number


# The ledger tool performs semantic validation. Never pass an arbitrary command line to its writer.
FIELDS = {'start': ({'repo','branch','reviewer','run-id','sha','name','pid'}, set()),
          'end': ({'run-id'}, set()), 'judge': ({'repo','branch','sha','stage','decision','reason'}, {'finding','extra'})}


def ledger_args(args):
    if not isinstance(args, list) or not 1 <= len(args) <= 192 or any(type(x) is not str or not x or len(x) > 2048
            or any(ord(c) < 32 or ord(c) == 127 for c in x) for x in args) or args[0] not in FIELDS:
        raise ValueError('invalid ledger request')
    action, *tail = args
    required, optional = FIELDS[action]
    result = [action]
    seen = set()
    it = iter(tail)
    for flag in it:
        name, sep, value = flag.partition('=')
        if not name.startswith('--'):
            raise ValueError('invalid ledger argument')
        key = name[2:]
        if key not in required | optional or key in seen:
            raise ValueError('invalid ledger option')
        seen.add(key)
        if not sep:
            value = next(it, '')
        if not value:
            raise ValueError('missing ledger value')
        result.append(name + '=' + value)
    if not required <= seen:
        raise ValueError('missing ledger argument')
    return result


@contextlib.contextmanager
def job_scratch():
    # Normal failures unwind immediately. After SIGKILL or power loss tmpfiles ages orphans,
    # skipping the whole subtree of any long-running request that holds this directory lock.
    with tempfile.TemporaryDirectory(dir=JOBS) as path:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield Path(path)
        finally:
            os.close(fd)


def worker_mounts(work, model=False):
    mounts = [f'BindPaths={work}:/work', 'BindReadOnlyPaths=' + str(LIB / 'crew-worker.py')]
    if model:
        mounts += ['SupplementaryGroups=crew-model', 'BindReadOnlyPaths=' + str(LIB / 'omp'),
                   f'BindReadOnlyPaths={RUN}/model.sock:/run/crew-model.sock']
    return mounts


def root_tree(root, account):
    for dest in ('usr', 'usr/bin', 'usr/lib', 'usr/lib64', 'usr/share', 'usr/local', 'usr/local/lib',
                 'usr/local/lib/crew-separated', 'usr/local/lib/crew-separated/bin', 'etc',
                 'var/lib/crew-ledger', 'sys', 'proc', 'dev', 'run', 'tmp', 'work'):
        path = root / dest
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o755)
    for link, target in [('bin','usr/bin'), ('lib','usr/lib'), ('lib64','usr/lib64')]:
        (root / link).symlink_to(target)
    # Tools doing libc user lookups need a passwd entry, not a bind of the host account database.
    group = root / 'etc/group'
    passwd = root / 'etc/passwd'
    group.write_text(f'{account.pw_name}:x:{account.pw_gid}:\n')
    passwd.write_text(f'{account.pw_name}:x:{account.pw_uid}:{account.pw_gid}::/nonexistent:/bin/false\n')
    group.chmod(0o444); passwd.chmod(0o444)
    root.chmod(0o755)


def launch(conn, unit, user, root, bindings, args, io, ledger=False, stop_timeout=5, observe=None):
    props = ['NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'PrivateDevices=yes', 'PrivateNetwork=yes',
             'ProtectSystem=strict', 'ProtectHome=yes', 'ProtectKernelTunables=yes',
             'ProtectKernelModules=yes', 'ProtectControlGroups=yes', 'RestrictSUIDSGID=yes', 'RestrictNamespaces=yes',
             'PrivateIPC=yes', 'SystemCallArchitectures=native', 'LimitFSIZE=1G',
             'LockPersonality=yes', 'MountAPIVFS=yes', 'UMask=0077', 'MemoryMax=8G', 'CPUQuota=400%',
             'TasksMax=512', 'KillMode=control-group', f'TimeoutStopSec={stop_timeout}', 'WorkingDirectory=/', f'RootDirectory={root}',
             'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
             'SystemCallFilter=~@mount @raw-io @reboot @swap @debug add_key keyctl request_key',
             'TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=1G,mode=1777 /dev/shm:rw,nosuid,nodev,noexec,size=64M,mode=1777']
    if not ledger:
        props += ['ProtectProc=invisible', 'ProcSubset=pid', 'RemoveIPC=yes']
    for directory in ('/usr/bin', '/usr/lib', '/usr/lib64', '/usr/share'):
        if Path(directory).is_dir():
            props.append('BindReadOnlyPaths=' + directory)
    props.extend(bindings)
    argv = ['/usr/bin/systemd-run', '--quiet', '--pipe', '--wait', '--collect', '--unit', unit,
            '--uid', user, '--gid', str(pwd.getpwnam(user).pw_gid)]
    # Do not leave an orphan worker if the socket-activated handler is forcibly stopped.
    handler = Path(Path('/proc/self/cgroup').read_text().strip().split('::')[-1]).name
    if re.fullmatch(r'crew-request@[^/]+\.service', handler):
        props += ['BindsTo=' + handler, 'After=' + handler]
    for prop in props:
        argv += ['-p', prop]
    argv += ['--', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'HOME=/nonexistent', 'LC_ALL=C.UTF-8']
    if ledger:
        argv += [f'CREW_CALLER_UID={caller_uid()}']
    proc = subprocess.Popen(argv + args, stdin=io[0], stdout=io[1], stderr=io[2], cwd='/')
    try:
        finished = os.pidfd_open(proc.pid)
        try:
            while True:
                ready, _, _ = select.select([conn, finished], [], [],
                                            crew_tracker.POLL_SECONDS if observe else None)
                if ready:
                    break
                observe()
        finally:
            os.close(finished)
        if conn in ready:  # Client exit or unexpected second request: cancel the service, not just systemd-run.
            raise ConnectionAbortedError('client disconnected')
        return proc.wait()
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=stop_timeout)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
        subprocess.run(['/usr/bin/systemctl', 'stop', unit], check=False, stdout=subprocess.DEVNULL)
        raise


def verify_fds(fds, n, ledger=False):
    if len(fds) != n:
        raise ValueError('wrong descriptor count')
    for i, fd in enumerate(fds):
        # Never let the privileged launcher inherit a caller's file, socket, device or procfs handle.
        # Ledger input alone may be a sealed, size-bounded anonymous memory file.
        if i == 0 and ledger:
            required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW
            if (os.readlink(f'/proc/self/fd/{fd}') != '/memfd:crew-ledger (deleted)' or
                    fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required != required or os.fstat(fd).st_size > 4 << 20):
                raise ValueError('invalid ledger data')
            continue
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if not re.fullmatch(r'pipe:\[[0-9]+\]', os.readlink(f'/proc/self/fd/{fd}')) or (
                flags & os.O_ACCMODE != (os.O_RDONLY if i == 0 else os.O_WRONLY)):
            raise ValueError('invalid data descriptor')


def cgroup_shape(raw):
    rows = raw.decode('ascii', 'replace').splitlines()
    unified = other = 0
    named = []
    for row in rows:
        if re.fullmatch(r'0::/[^\x00-\x1f]*', row):
            unified += 1
        elif match := re.fullmatch(r'([1-9][0-9]{0,4}:name=[\w.-]{1,64}):/[^\x00-\x1f]*', row, re.ASCII):
            named.append(match[1])
        else:
            other += 1
    return unified, named, other


def diagnose(conn, tag):
    # This uses the same unit launcher and mount policy as a test job. No
    # checkout, credential, socket, lease, caller path or caller command is passed.
    account = pwd.getpwnam('nobody')
    if not account.pw_uid or not account.pw_gid:
        raise ValueError('invalid diagnostic identity')
    with job_scratch() as scratch, tempfile.TemporaryFile(dir=scratch) as output:
        root = Path(scratch) / 'root'
        root_tree(root, account)
        rc = launch(conn, tag, account.pw_name, root, ['RuntimeMaxSec=10'],
                    ['/usr/bin/cat', '/proc/self/cgroup'], [subprocess.DEVNULL, output, subprocess.DEVNULL])
        output.seek(0)
        raw = output.read(32769)
    unified, named, other = cgroup_shape(raw) if rc == 0 and len(raw) <= 32768 else (0, [], 1)
    return {'unified': unified, 'named_v1': named[:32], 'other': other}


def valid_diagnostic(data):
    exact(data, 'unified', 'named_v1', 'other')
    if (not all(type(data[k]) is int and 0 <= data[k] <= 32768 for k in ('unified', 'other'))
            or not isinstance(data['named_v1'], list) or len(data['named_v1']) > 32
            or not all(isinstance(s, str) and re.fullmatch(r'[1-9][0-9]{0,4}:name=[\w.-]{1,64}', s, re.ASCII)
                       for s in data['named_v1'])):
        raise ValueError('invalid doctor reply')
    return data


def dispatch(conn, req, fds):
    if not isinstance(req, dict):
        raise ValueError('invalid request')
    if req.get('op') == 'check':
        exact(req, 'op'); verify_fds(fds, 0)
        if not (RUN / 'model.sock').is_socket() or not STATE.is_dir() or not JOBS.is_dir():
            raise ValueError('missing runtime paths')
        return [0, 0]
    tag = 'crew-job-' + uuid.uuid4().hex
    if req.get('op') == 'doctor':
        exact(req, 'op'); verify_fds(fds, 0)
        return diagnose(conn, tag)
    if req.get('op') == 'ledger':
        exact(req, 'op', 'args'); verify_fds(fds, 3, ledger=True)
        tail = ledger_args(req['args'])
        writer = pwd.getpwnam('crew-ledger')
        st = os.stat(LEDGER, follow_symlinks=False)
        if not writer.pw_uid or not stat.S_ISREG(st.st_mode) or st.st_uid != writer.pw_uid or st.st_mode & 0o022:
            raise ValueError('ledger owner or mode mismatch')
        with job_scratch() as scratch:
            root = Path(scratch) / 'root'; root_tree(root, writer)
            tool = str(LIB / 'bin/review-rounds')
            binds = ['BindPaths=' + LEDGER, 'BindReadOnlyPaths=' + tool, 'RuntimeMaxSec=60']
            # No writer account files or sockets inside its root; only the ledger itself is writable.
            return [launch(conn, tag, writer.pw_name, root, binds,
                    ['/usr/bin/python3', '-I', tool, '--ledger', LEDGER, *tail], fds, ledger=True), 0]
    if req.get('op') != 'job':
        raise ValueError('unknown request')
    policy = json.loads((LIB / 'crew-model-policy.json').read_bytes())
    user = profile(req, policy)
    kind = req['kind']; verify_fds(fds, 7 if kind == 'build' else 4)
    lock_path = STATE / (user + '.lock')
    with os.fdopen(os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as lock:
        # A caller bypassing its local queue still cannot start two jobs with one worker identity.
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not os.path.samestat(os.fstat(lock.fileno()), lock_path.stat()) or profile(req, policy) != user:
            raise ValueError('slot changed while admitting request')
        account = pwd.getpwnam(user)
        if not account.pw_uid or not account.pw_gid:
            raise ValueError('invalid worker identity')
        with job_scratch() as scratch:
            return run_job(conn, req, fds, tag, user, account, kind, scratch)


class BuildObservation:
    """Only the broker writes this pipe; it is never inherited by a worker."""

    def __init__(self, fd):
        self.fd = fd
        self.boot = crew_tracker.boot_id()
        self.marker = None
        os.set_blocking(fd, False)

    def enter(self, step):
        self.marker = crew_tracker.phase(step, crew_tracker.event('running'))
        self.publish()

    def observe(self):
        self.publish(time.monotonic_ns())

    def publish(self, monitor=None):
        packet = dict(self.marker, boot=self.boot, monitor=monitor)
        # One small atomic write. Under backpressure, a later sample of the
        # same phase still carries its original marker and observation time.
        with contextlib.suppress(BlockingIOError, BrokenPipeError):
            os.write(self.fd, json.dumps(packet).encode() + b'\n')


def run_job(conn, req, fds, tag, user, account, kind, scratch):
    if select.select([conn], [], [], 0)[0]:
        raise ConnectionAbortedError
    root = Path(scratch) / 'root'; root_tree(root, account)
    work = Path(scratch) / 'data'; work.mkdir(mode=0o700); os.chown(work, account.pw_uid, account.pw_gid)
    entry = str(LIB / 'crew-worker.py')
    binds = worker_mounts(work)
    cmd = ['/usr/bin/python3', '-I', entry]
    rc = launch(conn, tag + '-import', user, root, binds + ['RuntimeMaxSec=900'],
                cmd + ['import'], [fds[0], subprocess.DEVNULL, fds[2]])
    if rc:
        return [rc, 125]
    lease = STATE / (user + '.json')
    lease.write_text(json.dumps({'kind': kind, 'model': req['model'], 'unit': tag + '.service'}))
    lease.chmod(0o644)
    progress = BuildObservation(fds[6]) if kind == 'build' else None
    try:
        if progress:
            progress.enter(crew_tracker.MODEL)
        rc = launch(conn, tag, user, root, worker_mounts(work, model=True),
                    cmd + ['model', kind, req['model'], req['duration']], [subprocess.DEVNULL, *fds[1:3]],
                    observe=progress.observe if progress else None)
    finally:
        lease.unlink(missing_ok=True)
    if progress:
        progress.enter(crew_tracker.COLLECTION)
    with open('/dev/null', 'rb') as null:
        if kind != 'judge':
            launch(conn, tag + '-partial', user, root, binds + ['RuntimeMaxSec=30'],
                   cmd + ['partial', kind], [null, fds[3], fds[2]],
                   observe=progress.observe if progress else None)
        prc = 0
        if kind == 'build':
            prc = launch(conn, tag + '-patch', user, root, binds + ['RuntimeMaxSec=900'],
                    cmd + ['patch', req['sha']], [null, fds[4], fds[5]], observe=progress.observe)
    return [rc, prc]


def serve(conn, run=dispatch):
    fds = array.array('i')
    try:
        _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != caller_uid():
            raise PermissionError('peer not authorized')
        conn.settimeout(5)
        raw, ancillary, flags, _ = conn.recvmsg(LIMIT, socket.CMSG_SPACE(7 * fds.itemsize), socket.MSG_CMSG_CLOEXEC)
        for level, name, data in ancillary:
            if (level, name) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                fds.frombytes(data)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise ValueError('oversized request')
        conn.settimeout(None)
        result = run(conn, decode(raw), fds)
        reply = {'status': result}
    except (ValueError, OSError, KeyError, TypeError, RecursionError):
        reply = {'error': 'request refused or service unavailable'}
    finally:
        for fd in fds:
            os.close(fd)
    try:
        conn.sendall(json.dumps(reply).encode())
    except OSError:
        pass


def rpc(req, input_fd=None, outputs=(), *, progress=None):
    raw = json.dumps(req, separators=(',', ':')).encode()
    if len(raw) > LIMIT:
        raise ValueError('request too large')
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn, selectors.DefaultSelector() as poll, \
            contextlib.ExitStack() as stack:
        pending = bytearray()
        conn.connect(str(RUN / 'request.sock'))
        fds = [] if input_fd is None else [input_fd]
        with contextlib.ExitStack() as senders:
            remaining = {}
            for i, dest in enumerate(outputs):
                r, w = os.pipe()
                stack.callback(os.close, r)
                senders.callback(os.close, w)
                remaining[r] = STREAM_LIMITS[i]
                poll.register(r, selectors.EVENT_READ, dest)
                fds.append(w)
            if progress is not None:
                r, w = os.pipe()
                stack.callback(os.close, r)
                senders.callback(os.close, w)
                poll.register(r, selectors.EVENT_READ)
                fds.append(w)
            conn.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))] if fds else [])
        # Copy on the unprivileged caller side. The host broker never touches these destination files.
        while poll.get_map():
            for key, _ in poll.select():
                data = os.read(key.fd, 65536)
                if not data:
                    poll.unregister(key.fd)
                    if key.data is None:
                        progress(None)
                    continue
                if key.data is None:
                    pending.extend(data)
                    while (end := pending.find(b'\n')) != -1:
                        if end <= select.PIPE_BUF:
                            try:
                                progress(decode(pending[:end]))
                            except (ValueError, RecursionError):
                                progress(None)
                        else:
                            progress(None)
                        del pending[:end + 1]
                    if len(pending) > select.PIPE_BUF:
                        # An oversized unterminated packet invalidates this
                        # stream. Keep draining the descriptor for the broker.
                        progress(None)
                        pending.clear()
                        poll.modify(key.fd, selectors.EVENT_READ, False)
                    continue
                if key.data is False:
                    continue
                if len(data) > remaining[key.fd]:
                    raise OverflowError('result stream exceeded its byte limit; job cancelled')
                remaining[key.fd] -= len(data)
                data = memoryview(data)
                while data:
                    data = data[os.write(key.data, data):]
        data, _, flags, _ = conn.recvmsg(4096)
        if flags & socket.MSG_TRUNC:
            raise ValueError('truncated broker status')
        reply = decode(data)
    if isinstance(reply, dict) and 'error' in reply:
        raise ValueError(reply['error'])
    exact(reply, 'status')
    status = reply['status']
    if req == {'op': 'doctor'}:
        return valid_diagnostic(status)
    if not isinstance(status, list) or len(status) != 2 or any(
            type(n) is not int or not -signal.NSIG < n <= 255 for n in status):
        raise ValueError('invalid broker status')
    return status


def client(args):
    if args == ['check']:
        return rpc({'op':'check'})[0]
    if args == ['doctor']:
        print(json.dumps(rpc({'op': 'doctor'})))
        return 0
    if args and args[0] == 'ledger':
        tail = ledger_args(args[1:])
        with os.fdopen(os.memfd_create('crew-ledger', os.MFD_ALLOW_SEALING), 'w+b') as inp:
            if tail[0] == 'end':
                data = sys.stdin.buffer.read((4 << 20) + 1)
                if len(data) > 4 << 20:
                    raise ValueError('ledger input too large')
                inp.write(data); inp.seek(0)
            fcntl.fcntl(inp, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK)
            return rpc({'op':'ledger','args':tail}, inp.fileno(), [1, 2])[0]
    if not args or args[0] != 'job' or len(args) not in (8, 12):
        raise ValueError('invalid client invocation')
    _, kind, slot, model, duration, sha, stage, part, *patch = args
    if bool(patch) != (kind == 'build'):
        raise ValueError('invalid result descriptors')
    items = ['prompt.md'] if kind == 'judge' else ['repo', 'prompt.md']
    with contextlib.ExitStack() as stack:
        outputs = [stack.enter_context(open(p, 'wb')).fileno() for p in [part, *patch[:2]]]
        progress = None
        if patch:
            folder = Path(patch[3])
            def progress(packet):
                try:
                    crew_tracker.broker_update(folder, packet)
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    if packet is not None:
                        progress(None)
        tar = subprocess.Popen(['/usr/bin/tar', '-C', stage, '-cf', '-', '--', *items], stdout=subprocess.PIPE)
        try:
            rc, prc = rpc(dict(op='job', kind=kind, slot=slot, model=model, duration=duration, sha=sha),
                          tar.stdout.fileno(), [1, 2, *outputs], progress=progress)
        finally:
            tar.stdout.close(); trc = tar.wait()
            if progress is not None:
                progress(None)
        if patch:
            Path(patch[2]).write_text(str(prc))
    if trc:
        raise ValueError('incomplete checkout archive')
    if kind in ('codex', 'codex-security'):
        # Independent of worker exit status (which can itself be 74). This caller-private
        # marker is not part of the checkout archive and is published only after all I/O.
        (Path(stage) / '.review-complete').touch(exist_ok=False)
    return rc


def test_worker(user='crew-job-b1'):
    # Operator TEST only. The synthetic host canary is readable by any uid *outside* the jail.
    if not user.startswith('crew-job-b') or not crew_pool.allows(crew_pool.active(), 'b', user[10:]):
        raise ValueError('test-worker takes a build worker account')
    account = pwd.getpwnam(user)
    with (STATE / (user + '.lock')).open('rb') as lock, job_scratch() as scratch, \
            tempfile.NamedTemporaryFile(dir=STATE, prefix='test-model-login-') as canary, \
            contextlib.ExitStack() as stack:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        keep, conn = socket.socketpair()
        stack.enter_context(keep); stack.enter_context(conn)
        canary.write(b'not a provider credential'); canary.flush(); os.fchmod(canary.fileno(), 0o444)
        root = Path(scratch) / 'root'; root_tree(root, account)
        work = Path(scratch) / 'data'; work.mkdir(mode=0o700); os.chown(work, account.pw_uid, account.pw_gid)
        check = work / 'checkout-test.py'
        check.write_text(r'''
import os, resource, socket, sys
from pathlib import Path
uid, canary, phase = sys.argv[1:]
if os.getuid() != int(uid) or not os.getuid() or "NoNewPrivs:\t1" not in Path("/proc/self/status").read_text().splitlines():
    sys.exit("wrong worker identity or privileges")
if Path("/run/crew-model.sock").is_socket() != (phase in ("denied", "admitted")):
    sys.exit("wrong model socket visibility")
for path in ("/var/lib/crew-model", "/run/crew-separated/request.sock"):
    try:
        os.stat(path)
    except (FileNotFoundError, PermissionError):
        continue
    sys.exit("unexpected host path in worker")
try:
    open(canary, "rb")
except (FileNotFoundError, PermissionError):
    pass
else:
    sys.exit("host credential canary readable by checkout")
if resource.getrlimit(resource.RLIMIT_FSIZE)[1] != 1 << 30:
    sys.exit("worker file-size backstop missing")
shm = Path('/dev/shm/crew-isolation-canary')
if shm.exists():
    sys.exit("shared memory persisted across worker units")
if phase in ("denied", "admitted"):
    shm.write_text('private to this phase')
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect('/run/crew-model.sock')
        if phase == "admitted":
            # Invalid body exercises admission and the request parser without inference.
            sock.sendall(b'POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 1\r\n\r\n?')
        expected = b'400' if phase == "admitted" else b'403'
        if not sock.makefile('rb').readline(128).startswith(b'HTTP/1.1 ' + expected + b' '):
            sys.exit('unexpected model gateway admission result')
    Path("/work/result").write_text("from checkout")
elif Path("/work/result").read_text() != "from checkout":
    sys.exit("lost checkout between units")
''')
        check.chmod(0o444)
        for phase in ('denied', 'admitted', 'collector'):
            tag = 'crew-job-' + uuid.uuid4().hex
            lease = STATE / (user + '.json')
            if phase == 'admitted':
                policy = json.loads((LIB / 'crew-model-policy.json').read_bytes())
                with lease.open('x') as f:
                    json.dump({'kind': 'build', 'model': policy['build'][0], 'unit': tag + '.service'}, f)
                lease.chmod(0o644)
            try:
                rc = launch(conn, tag, user, root, worker_mounts(work, phase != 'collector') + ['RuntimeMaxSec=30'],
                            ['/usr/bin/python3', '-I', '/work/checkout-test.py', str(account.pw_uid), canary.name,
                             phase], [subprocess.DEVNULL, 1, 2])
            finally:
                if phase == 'admitted':
                    lease.unlink()
            if rc:
                return rc
        print('crew worker isolation TEST passed')
        return 0

def client_main(args):
    try:
        return client(args)
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        print(f'crew-request: {exc}', file=sys.stderr)
        return 74 if args[:1] == ['job'] else 1


if __name__ == '__main__':
    try:
        if sys.argv[1:2] == ['test-worker'] and len(sys.argv) <= 3 and os.getuid() == 0:
            sys.exit(test_worker(*sys.argv[2:]))
        if sys.argv[1:] == ['serve'] and os.getuid() == 0:
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))
            with socket.socket(fileno=0) as client_socket:
                serve(client_socket)
        else:
            sys.exit(client_main(sys.argv[1:]))
    except (OSError, ValueError, KeyError) as e:
        sys.exit(f'crew-request: {e}')
