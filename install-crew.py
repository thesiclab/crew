#!/usr/bin/python3 -IB
"""Install or remove Crew on a clean systemd host. No provider call during install."""

import argparse
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
SOURCE = Path(__file__).absolute().parent
LIB = Path('/usr/local/lib/crew-separated')
ENTRY = LIB / 'install-crew.py'
COMMAND = Path('/usr/local/bin/crew')
RUN = Path('/run/crew-separated')
CONFIG = Path('/etc/crew')
STATE = Path('/var/lib/crew-separated')
HOME = Path('/var/lib/crew-model')
LEDGER = Path('/var/lib/crew-ledger')
JOURNAL = Path('/var/lib/crew-installer')
SYSTEMD = Path('/etc/systemd/system')
TMPFILES = Path('/etc/tmpfiles.d/crew-separated.conf')
SYSUSERS = LIB / 'crew-sysusers.conf'
SOCKETS = ('crew-request.socket', 'crew-model.socket')
PROBE = 'crew-egress-check.service'
SLICE = 'crewmodel.slice'
PY = '/usr/bin/python3'
OMP_URL = 'https://github.com/can1357/oh-my-pi/releases/download/v19.4.10/omp-linux-x64'
OMP_HASH = '1c96e9e542a88e4aa71af4b4c2c74066956b96b348a951199bbb437f94c41c18'
OMP_SIZE = 322160816
LIB_FILES = ('crew-request.py', 'crew-model.py', 'crew-worker.py', 'crew_pool.py',
             'crew-pipeline.py', 'crew-doctor.py', 'crew_tracker.py', 'crew-model-policy.json')
BIN_FILES = {'crew': 'crew-pipeline-entry.sh', 'crew-raw': 'crew.sh',
             'outside-build': 'crew-pipeline-outside.sh', 'outside-build-raw': 'outside-build.sh',
             'second-opinion': 'second-opinion.sh', 'codex-review': 'codex-review.sh',
             'review-core': 'review-core.sh', 'review-judge': 'review-judge.py',
             'review-rounds': 'review-rounds.py', 'review-merge': 'review-merge.py',
             'stage-repo': 'stage-repo.sh'}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ancestry(path, owner=0):
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022,
                f'unsafe directory: {parent}')


def metadata(path, kind, owner, mode=None):
    info = path.lstat()
    require(kind(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022
            and (mode is None or stat.S_IMODE(info.st_mode) == mode)
            and (not stat.S_ISREG(info.st_mode) or info.st_nlink == 1), f'unsafe path: {path}')
    return info


def source_file(path, trusted):
    if trusted:
        ancestry(path)
        metadata(path, stat.S_ISREG, 0)
    else:
        require(stat.S_ISREG(path.lstat().st_mode), f'not a regular file: {path}')
    return path.read_bytes()


def open_omp(path, trusted):
    if trusted:
        ancestry(path)
        metadata(path, stat.S_ISREG, 0)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    file = os.fdopen(fd, 'rb')
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size != OMP_SIZE or (trusted and (
            info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1)):
        file.close()
        raise ValueError('not the pinned OMP file (type, ownership, or size)')
    return file


def verify_omp(file):
    require(hashlib.file_digest(file, 'sha256').hexdigest() == OMP_HASH, 'pinned OMP checksum mismatch')
    file.seek(0)


def slot_names(builders, reviewers):
    return ['crew-job-j1', *(f'crew-job-{role}{i}' for role, n in
            (('b', builders), ('r', reviewers), ('s', reviewers)) for i in range(1, n + 1))]


def proxy_address(address):
    host, sep, port = address.partition(':')
    ip = ipaddress.IPv4Address(host)
    require(sep and port.isascii() and port.isdigit() and len(port) <= 5 and 1 <= int(port) <= 65535
            and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                     or ip.is_reserved or ip == ipaddress.IPv4Address('255.255.255.255')),
            'proxy must be a dedicated non-loopback unicast IPv4:port')
    return str(ip), int(port)


def fields(values):
    return ''.join(f'{k}={v}\n' for k, v in values.items())


def gateway_properties():
    return {'User': 'crew-model', 'Group': 'crew-model', 'Slice': SLICE, 'MemoryMax': '1G',
            'TasksMax': '64', 'PrivateTmp': 'yes', 'PrivateDevices': 'yes', 'ProtectHome': 'yes',
            'ProtectSystem': 'strict', 'ReadWritePaths': str(HOME), 'WorkingDirectory': '/',
            'NoNewPrivileges': 'yes', 'UMask': '0077', 'CapabilityBoundingSet': '',
            'ProtectControlGroups': 'yes', 'RestrictNamespaces': 'yes',
            'TemporaryFileSystem': '/run:ro', 'BindReadOnlyPaths': f'{RUN}/state',
            'InaccessiblePaths': f'-/srv {STATE} {LEDGER}', 'RestrictAddressFamilies': 'AF_UNIX AF_INET'}


def gateway_command(proxy, *command):
    url = f'http://{proxy[0]}:{proxy[1]}'
    env = {**ENV, 'HOME': str(HOME), 'XDG_CONFIG_HOME': f'{HOME}/.config',
           'XDG_CACHE_HOME': f'{HOME}/.cache', 'TERM': 'xterm-256color',
           **dict.fromkeys(('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'), url)}
    return ['/usr/bin/env', '-i', *(f'{key}={value}' for key, value in env.items()), *map(str, command)]


def units(uid, proxy):
    files = {SLICE: f'''[Unit]
Description=Crew model gateway network and resource boundary

[Slice]
IPAddressDeny=any
IPAddressAllow={proxy[0]}/32
MemoryMax=6G
TasksMax=512
''', PROBE: f'''[Unit]
Description=Require active cgroup network filters for Crew
BindsTo={SLICE}
After={SLICE}

[Service]
Type=oneshot
Slice={SLICE}
RemainAfterExit=yes
ExecStart={PY} -IB {ENTRY} check-egress
'''}
    for kind in ('request', 'model'):
        request = kind == 'request'
        deps = 'crew-model.socket' if request else PROBE
        files[f'crew-{kind}.socket'] = f'''[Unit]
Description=Crew {kind} socket
Requires={deps}
After=systemd-tmpfiles-setup.service {deps}

[Socket]
{'ListenSequentialPacket' if request else 'ListenStream'}={RUN}/{kind}.sock
SocketUser={uid if request else 'root'}
SocketGroup={'root' if request else 'crew-model'}
SocketMode={'0600' if request else '0660'}
DirectoryMode=0755
Accept=yes
RemoveOnStop=yes
MaxConnections={64 if request else 32}

[Install]
WantedBy=sockets.target
'''
        command = [PY, '-IB', str(LIB / f'crew-{kind}.py'), 'serve' if request else 'admit']
        if request:
            props = {'ProtectHome': 'yes', 'ProtectSystem': 'strict', 'NoNewPrivileges': 'yes',
                     'UMask': '0077', 'RestrictAddressFamilies': 'AF_UNIX',
                     'CapabilityBoundingSet': 'CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER',
                     'ReadWritePaths': f'{STATE}/jobs {RUN}/state',
                     'InaccessiblePaths': f'{HOME} -/srv', 'SuccessExitStatus': '143'}
            deps = ''
        else:
            props = gateway_properties()
            command = gateway_command(proxy, *command)
            deps = f'BindsTo={PROBE}\nAfter={PROBE}\n'
        files[f'crew-{kind}@.service'] = (f'[Unit]\nDescription=Crew {kind} connection\n{deps}\n[Service]\n'
            'StandardInput=socket\nStandardOutput=socket\nStandardError=journal\n'
            + fields(props) + 'ExecStart=' + ' '.join(command) + '\n')
    return {SYSTEMD / name: (value.encode(), 0o644) for name, value in files.items()}


def system(*argv, capture=False, timeout=120):
    print('+', ' '.join(map(str, argv)), file=sys.stderr, flush=True)
    return subprocess.run(argv, check=True, env=ENV, cwd='/', timeout=timeout, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def systemctl(*args, **kwargs):
    return system('/usr/bin/systemctl', *args, **kwargs)


def identity(name):
    try:
        info = pwd.getpwnam(name)
    except KeyError:
        return None
    group = grp.getgrnam(name)
    home = str(HOME) if name == 'crew-model' else '/nonexistent'
    require(0 < info.pw_uid < 1000 and 0 < info.pw_gid < 1000 and info.pw_gid == group.gr_gid
            and not group.gr_mem and info.pw_dir == home and info.pw_shell == '/usr/sbin/nologin',
            f'unexpected Crew identity: {name}')
    return [info.pw_uid, info.pw_gid]


# Older journals retained only the installed file digest, not the model choices.
LEGACY_STOCK_JUDGE = 'd297f760c13a1517fff76ba87b5c8bf745e4404f6cb9e416ea0705f2627289b3'
ROLE_MODELS = {'build': 'build_model', 'codex': 'codex_model', 'codex-security': 'security_model', 'judge': 'judge_model'}


def configure_models(files, old, overrides):
    path = CONFIG / 'review-judge.json'
    config = json.loads(files[path][0])
    keys = ('default_model', *ROLE_MODELS.values())
    staged = {k: config.pop(k) for k in keys if k in config}
    retained = (old or {}).get('model_choices', {})
    if old and 'model_choices' not in old:
        previous = old['files'].get(str(path), [None])[0]
        if previous == LEGACY_STOCK_JUDGE:
            retained = {'default_model': 'openai-codex/gpt-6.2-sol'}
        elif previous == sha(files[path][0]):
            retained = staged
        else:
            require(all(overrides.get(key) for key in ROLE_MODELS.values()),
                    'custom legacy model settings cannot be recovered from the journal; specify all four role choices')
    policy = json.loads(files[LIB / 'crew-model-policy.json'][0])
    config.update(staged)
    config.update({k: retained[k] for k in keys if k in retained})
    config.update({k: overrides[k] for k in keys if overrides.get(k) is not None})
    require(config.get('default_model') or all(config.get(k) for k in ROLE_MODELS.values()),
            'choose a model: specify --model-id PROVIDER/ID or all four role choices')
    for role, key in ROLE_MODELS.items():
        model = config.get(key, config.get('default_model'))
        require(model in policy[role], f'{role} model not admitted by installed role policy: {model}')
        print(f'  {role}: {model}', flush=True)
    require('default_model' not in config or any(config['default_model'] in models for models in policy.values()),
            'default model not admitted by installed policy')
    files[path] = (json.dumps(config, indent=2).encode() + b'\n', files[path][1])
    return {k: config[k] for k in keys if k in config}


def payload(uid, builders, reviewers, proxy, trusted):
    slots = slot_names(builders, reviewers)
    files = {LIB / name: (source_file(SOURCE / 'runtime' / name, trusted), 0o644) for name in LIB_FILES}
    files.update({LIB / 'bin' / name: (source_file(SOURCE / 'runtime' / src, trusted), 0o755)
                  for name, src in BIN_FILES.items()})
    files[ENTRY] = (source_file(Path(__file__).absolute(), trusted), 0o755)
    files[CONFIG / 'review-judge.json'] = (source_file(SOURCE / 'runtime/review-judge.json', trusted), 0o644)
    files[CONFIG / 'caller.uid'] = (f'{uid}\n'.encode(), 0o644)
    files[CONFIG / 'crew-pool.active.json'] = (json.dumps({'builders': builders, 'reviewers': reviewers}).encode() + b'\n', 0o644)
    files.update(units(uid, proxy))
    files[TMPFILES] = ((f'd {RUN} 0755 root root -\nd {RUN}/state 0755 root root -\n'
                       f'd {STATE}/jobs 0700 root root 1d\n'
                       + ''.join(f'f {RUN}/state/{name}.lock 0644 root root -\n' for name in slots)).encode(), 0o644)
    files[SYSUSERS] = ((''.join(f'u {name} - "Crew service" {HOME if name == "crew-model" else "/nonexistent"}'
                               ' /usr/sbin/nologin\n' for name in ['crew-model', 'crew-ledger', *slots])).encode(), 0o644)
    return files


def host():
    require(os.geteuid() == 0, 'run from a root-owned staging directory as root')
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64' and sys.version_info >= (3, 11),
            'requires x86-64 Linux and Python 3.11 or later')
    release = re.match(r'([0-9]+)\.([0-9]+)', platform.release())
    require(release and tuple(map(int, release.groups())) >= (6, 5), 'requires Linux 6.5+ (SO_PEERPIDFD)')
    require(Path('/proc/1/comm').read_text().strip() == 'systemd' and Path('/sys/fs/cgroup/cgroup.controllers').is_file(),
            'requires systemd as PID 1 with cgroup v2')
    for tool in ('systemctl', 'systemd-run', 'systemd-sysusers', 'systemd-tmpfiles', 'runuser',
                 'setfacl', 'getfacl', 'bpftool', 'git', 'bash', 'tar', 'timeout', 'flock'):
        require(shutil.which(tool, path=ENV['PATH']), f'missing dependency: {tool}')


def exists(path):
    return os.path.lexists(path)


def make_dir(path, mode, uid, gid):
    path.mkdir(mode=0o700)
    os.chown(path, uid, gid)
    path.chmod(mode)


def publish(path, contents, mode):
    # Never replace a path that appeared since preflight. Publish complete files only.
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(contents)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)


class Installer:
    def __init__(self, root=Path('/')):
        self.root = root

    def path(self, path):
        return self.root / path.relative_to('/')

    def collision(self, path):
        require(not exists(self.path(path)), f'refusing to replace existing path: {path}')

    def saved(self):
        path = self.path(JOURNAL / 'state.json')
        if not exists(path):
            return None
        ancestry(path)
        metadata(path, stat.S_ISREG, 0, 0o600)
        return json.loads(path.read_bytes())

    def save(self, state):
        path = self.path(JOURNAL / 'state.json')
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            name = Path(tmp.name)
            try:
                tmp.write((json.dumps(state, indent=2) + '\n').encode())
                tmp.flush()
                os.fsync(tmp.fileno())
                name.replace(path)
                fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                name.unlink(missing_ok=True)

    def parents(self):
        for path in (LIB, COMMAND, RUN, CONFIG, STATE, HOME, LEDGER, JOURNAL, TMPFILES, SYSTEMD / PROBE):
            ancestry(self.path(path))

    def _check_units(self, names):
        # Use the running manager's load path to catch files added since its last reload,
        # including drop-ins with no fragment and templates with no loaded instances.
        paths = tuple(map(Path, shlex.split(systemctl('show', '-p', 'UnitPath', '--value', capture=True))))
        require(paths and all(path.is_absolute() for path in paths), 'cannot determine systemd unit load path')
        runtime_fields = ('FragmentPath', 'SourcePath', 'DropInPaths', 'UnitFileState', 'Job')
        for name in names:
            message = f'refusing to replace existing unit: {name}'
            stem, suffix = name.rsplit('.', 1)
            template = stem.endswith('@')
            instance = f'{stem}*.{suffix}'
            drop_ins = [f'{name}.d', f'{suffix}.d']
            drop_ins.extend(f'{stem[:i + 1]}.{suffix}.d' for i, char in enumerate(stem) if char == '-')
            if template:
                drop_ins.append(f'{instance}.d')
            for path in paths:
                directory = self.path(path)
                require(not exists(directory / name), message)
                require(not template or not any(directory.glob(instance)), message)
                require(not any(next(directory.glob(f'{drop_in}/*.conf'), None) for drop_in in drop_ins), message)
            if template:
                # Templates aren't runtime units; check their instances instead.
                current = systemctl('list-units', '--all', '--plain', '--no-legend', '--no-pager',
                                    instance, capture=True)
                require(not current.strip(), message)
                continue
            properties = systemctl('show', '--all', '-p', ','.join(('LoadState', 'ActiveState', *runtime_fields)),
                                   name, capture=True)
            current = dict(line.split('=', 1) for line in properties.splitlines())
            vacant_states = ('not-found', 'loaded') if name == SLICE else ('not-found',)
            require(current.get('LoadState') in vacant_states and current.get('ActiveState') == 'inactive'
                    and all(current.get(field) == '' for field in runtime_fields), message)

    def preflight(self, uid, slots, files):
        old = self.saved()
        require(not old or old['phase'] == 'removed', 'Crew install or incomplete rollback already present')
        require(not old or old['uid'] == uid, 'retained data belongs to a different Crew caller')
        if exists(self.path(JOURNAL)):
            metadata(self.path(JOURNAL), stat.S_ISDIR, 0, 0o700)
        for path in (LIB, COMMAND, RUN, CONFIG, TMPFILES, *(p for p in files if p.parent == SYSTEMD)):
            self.collision(path)
        known = old['identities'] if old else {}
        for name in {*known, 'crew-model', 'crew-ledger', *slots}:
            current = identity(name)
            if name in known:
                require(current == known[name], f'retained identity changed: {name}')
            else:
                require(current is None, f'Crew account already exists: {name}')
                try:
                    grp.getgrnam(name)
                except KeyError:
                    pass
                else:
                    raise ValueError(f'Crew group already exists: {name}')
        for path in (STATE, HOME, LEDGER):
            if not old or str(path) not in old['retained']:
                self.collision(path)
            else:
                self.check_retained(path, old)
        self._check_units(p.name for p in files if p.parent == SYSTEMD)
        return old

    def check_retained(self, path, state):
        owner = {HOME: 'crew-model', LEDGER: 'crew-ledger'}.get(path)
        uid = state['identities'][owner][0] if owner else 0
        info = metadata(self.path(path), stat.S_ISDIR, uid, 0o710 if path == LEDGER else 0o700)
        require([info.st_dev, info.st_ino] == state['retained'][str(path)], f'retained directory changed: {path}')
        if path == LEDGER:
            info = metadata(self.path(path / 'rounds.tsv'), stat.S_ISREG, uid, 0o640)
            require([info.st_dev, info.st_ino] == state['ledger'], 'retained ledger replaced')
            self.test_ledger(state['uid'])

    def test_ledger(self, uid):
        path = self.path(LEDGER / 'rounds.tsv')
        caller = ('/usr/sbin/runuser', '-u', pwd.getpwuid(uid).pw_name, '--', '/usr/bin/test')
        system(*caller, '-r', path)
        system(*caller, '!', '-w', path)
        # The file is writer-owned and its only grant to the caller is read access.
        for file, rights in ((path, 'r--'), (path.parent, '--x')):
            acl = system('/usr/bin/getfacl', '--omit-header', '--numeric', '--absolute-names', file, capture=True)
            require(f'user:{uid}:{rights}' in acl.splitlines(), f'wrong caller ACL on {file}')

    def install(self, uid, builders, reviewers, proxy, files, omp, model_choices=None):
        slots = slot_names(builders, reviewers)
        old = self.preflight(uid, slots, files)
        print(f'Plan: install Crew for UID {uid}, {builders} build and {reviewers} review slots; '
              f'gateway limited to CONNECT proxy {proxy[0]}:{proxy[1]}.', flush=True)
        choices = configure_models(files, old, model_choices or {})
        print(f'Root-owned files under {LIB}, {CONFIG}; systemd sockets, dedicated accounts and {JOURNAL}.', flush=True)
        print(f'Keep {HOME}, {LEDGER} and {STATE} on uninstall. The installer does not log in or call a model.', flush=True)
        if not confirm('Install Crew?'):
            return
        require(self.preflight(uid, slots, files) == old, 'host changed during confirmation')
        journal = self.path(JOURNAL)
        if not exists(journal):
            make_dir(journal, 0o700, 0, 0)
        state = {'phase': 'installing', 'uid': uid, 'proxy': proxy, 'slots': slots,
                 'identities': (old or {}).get('identities', {}), 'retained': (old or {}).get('retained', {}),
                 'ledger': (old or {}).get('ledger'), 'model_choices': (old or {}).get('model_choices', choices),
                 'units_touched': False, 'files': {}}
        state['files'] = {str(p): [sha(data), mode] for p, (data, mode) in files.items()}
        state['files'][str(LIB / 'omp')] = [OMP_HASH, 0o755]
        self.save(state)
        print(f'Undo journal: {journal / "state.json"}', flush=True)
        try:
            for path, mode in ((LIB, 0o755), (LIB / 'bin', 0o755), (CONFIG, 0o755)):
                make_dir(self.path(path), mode, 0, 0)
            for path, (data, mode) in files.items():
                publish(self.path(path), data, mode)
            self.copy_omp(omp)
            try:
                system('/usr/bin/systemd-sysusers', str(self.path(SYSUSERS)))
            finally:
                for name in ('crew-model', 'crew-ledger', *slots):
                    if (ids := identity(name)) is not None:
                        state['identities'][name] = ids
                self.save(state)
            require(all(name in state['identities'] for name in ('crew-model', 'crew-ledger', *slots)),
                    'one or more Crew accounts were not created')
            self.persistent(state)
            system('/usr/bin/systemd-tmpfiles', '--create', str(self.path(TMPFILES)))
            systemctl('daemon-reload')
            state['units_touched'] = True
            self.save(state)
            systemctl('enable', '--now', *SOCKETS)
            print('TEST: verify gateway filter, caller access, ledger ACL and worker isolation without a model.', flush=True)
            self.test(state)
            self.path(COMMAND).symlink_to(LIB / 'bin/crew')
            state.update(phase='installed', model_choices=choices)
            self.save(state)
        except BaseException:
            print('Install failed; undoing managed runtime files and units.', file=sys.stderr, flush=True)
            self.remove(state)
            raise
        print(f'Installed. See INSTALL.md for explicit gateway login and readiness; removal: {ENTRY} uninstall', flush=True)

    def persistent(self, state):
        for path, mode, owner in ((STATE, 0o700, None), (HOME, 0o700, 'crew-model'), (LEDGER, 0o710, 'crew-ledger')):
            if str(path) in state['retained']:
                continue
            live = self.path(path)
            uid, gid = state['identities'][owner] if owner else (0, 0)
            make_dir(live, mode, uid, gid)
            info = live.stat()
            if path == LEDGER:
                file = live / 'rounds.tsv'
                try:
                    with file.open('xb') as ledger:
                        os.fchown(ledger.fileno(), uid, gid)
                        os.fchmod(ledger.fileno(), 0o600)
                    system('/usr/bin/setfacl', '-m', f'u:{state["uid"]}:--x', live)
                    system('/usr/bin/setfacl', '-m', f'u:{state["uid"]}:r--', file)
                except BaseException:
                    # Nothing can write this new ledger until the sockets start.
                    file.unlink(missing_ok=True)
                    live.rmdir()
                    raise
                file_info = file.stat()
                state['ledger'] = [file_info.st_dev, file_info.st_ino]
            state['retained'][str(path)] = [info.st_dev, info.st_ino]
            self.save(state)

    def copy_omp(self, source):
        path = self.path(LIB / 'omp')
        digest = hashlib.sha256()
        with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
            for chunk in iter(lambda: source.read(1 << 20), b''):
                digest.update(chunk)
                tmp.write(chunk)
            require(digest.hexdigest() == OMP_HASH, 'pinned OMP checksum mismatch')
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o755)
            os.fsync(tmp.fileno())
            os.link(tmp.name, path)

    def test(self, state):
        uid = state['uid']
        for unit in (*SOCKETS, PROBE):
            systemctl('is-active', '--quiet', unit)
        for kind, owner, mode in (('request', uid, 0o600), ('model', 0, 0o660)):
            sock = self.path(RUN / f'{kind}.sock')
            info = sock.lstat()
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == owner and stat.S_IMODE(info.st_mode) == mode
                    and info.st_gid == (0 if kind == 'request' else state['identities']['crew-model'][1]),
                    f'wrong socket ownership or permissions: {sock}')
        self.test_ledger(uid)
        system('/usr/sbin/runuser', '-u', pwd.getpwuid(uid).pw_name, '--', PY, '-IB', LIB / 'crew-request.py', 'check', timeout=15)
        system(PY, '-IB', LIB / 'crew-request.py', 'test-worker', timeout=90)

    def remove(self, state):
        # Verify every still-present managed file before stopping or removing anything.
        for name, (digest, mode) in state['files'].items():
            path = self.path(Path(name))
            if exists(path):
                ancestry(path)
                metadata(path, stat.S_ISREG, 0, mode)
                with path.open('rb') as file:
                    require(hashlib.file_digest(file, 'sha256').hexdigest() == digest,
                            f'managed file changed; refusing removal: {path}')
        command = self.path(COMMAND)
        if exists(command):
            require(command.is_symlink() and command.readlink() == LIB / 'bin/crew', f'launcher changed: {command}')
        if state['units_touched']:
            systemctl('disable', '--now', *SOCKETS)
            systemctl('stop', 'crew-request@*.service', 'crew-model@*.service',
                      'crew-job-*.service', 'crew-test-*.service', 'crew-gateway-*.service', PROBE, SLICE)
        command.unlink(missing_ok=True)
        for name in state['files']:
            self.path(Path(name)).unlink(missing_ok=True)
        run = self.path(RUN)
        if exists(run):
            ancestry(run)
            metadata(run, stat.S_ISDIR, 0)
            leases = run / 'state'
            if exists(leases):
                metadata(leases, stat.S_ISDIR, 0)
                for name in state['slots']:
                    for suffix in ('.lock', '.json'):
                        p = leases / (name + suffix)
                        if exists(p):
                            metadata(p, stat.S_ISREG, 0)
                            p.unlink()
                leases.rmdir()
            run.rmdir()
        for directory in (LIB / 'bin', LIB, CONFIG):
            p = self.path(directory)
            if exists(p):
                p.rmdir()
        if state['units_touched']:
            systemctl('daemon-reload')
        state['phase'] = 'removed'
        self.save(state)
        print(f'Removed Crew runtime. Kept identities and {HOME}, {LEDGER}, {STATE} for recovery.', flush=True)


def confirm(question):
    require(sys.stdin.isatty(), 'confirmation requires an interactive terminal')
    return input(f'{question} [y/N] ').strip().lower() in ('y', 'yes')


def check_egress():
    # systemd compiles a slice's IP access rules into its leaf services, not the slice.
    # Query the running probe's exact leaf, never unrelated or inherited programs.
    leaf = f'/{SLICE}/{PROBE}'
    require(f'0::{leaf}' in Path('/proc/self/cgroup').read_text().splitlines(),
            f'Crew egress check must run in {leaf}')
    tool = shutil.which('bpftool', path=ENV['PATH'])
    require(tool, 'bpftool is required to verify gateway confinement')
    output = system(tool, '-j', 'cgroup', 'show', f'/sys/fs/cgroup{leaf}', capture=True, timeout=10)
    missing = f'Crew gateway probe cgroup {leaf} lacks kernel ingress/egress filters'
    require(output.strip(), missing)
    programs = json.loads(output)
    require(isinstance(programs, list), 'invalid bpftool cgroup program list')
    kinds = {program['attach_type'].removeprefix('cgroup_inet_') for program in programs
             if isinstance(program, dict) and type(program.get('id')) is int and program['id'] > 0
             and isinstance(program.get('attach_type'), str)}
    require({'egress', 'ingress'} <= kinds, missing)


def gateway_step(state, login):
    require(state and state['phase'] == 'installed', 'Crew not installed')
    systemctl('start', PROBE, timeout=15)
    if login:
        require(sys.stdin.isatty(), 'device login requires an interactive terminal')
        command = [LIB / 'omp', 'login', 'openai-codex-device']
    else:
        command = [PY, '-IB', LIB / 'crew-model.py', 'ready']
    system('/usr/bin/systemd-run', '--quiet', '--wait', '--collect', '--unit=crew-gateway-' + ('login' if login else 'ready'),
           '--pty' if login else '--pipe', f'--property=BindsTo={PROBE}', f'--property=After={PROBE}',
           f'--property=RuntimeMaxSec={900 if login else 60}s',
           *[f'--property={key}={value}' for key, value in gateway_properties().items()], '--',
           *gateway_command(state['proxy'], *command), timeout=900 if login else 60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    verify = subs.add_parser('verify', help='verify separately downloaded OMP and source inventory, without sudo')
    verify.add_argument('--omp', type=Path, required=True)
    install = subs.add_parser('install', help='first install or reinstall after uninstall')
    install.add_argument('--omp', type=Path, required=True)
    install.add_argument('--caller', required=True, help='one existing local username')
    install.add_argument('--proxy', required=True, help='dedicated allowlisted CONNECT proxy IPv4:port')
    install.add_argument('--builders', type=int, default=2)
    install.add_argument('--reviewers', type=int, default=2)
    install.add_argument('--model-id', dest='default_model', help='trusted default provider/id (does not grant access)')
    for role, key in ROLE_MODELS.items():
        flag = {'codex': 'review', 'codex-security': 'security'}.get(role, role)
        install.add_argument('--' + flag + '-model', dest=key, help=f'explicit provider/id for {role}')
    for command in ('uninstall', 'login', 'ready', 'check-egress'):
        subs.add_parser(command)
    args = parser.parse_args()
    if args.command == 'verify':
        payload(1000, 1, 1, ('192.0.2.1', 3128), False)
        with open_omp(args.omp, False) as omp:
            verify_omp(omp)
        print(f'OMP ({OMP_URL}) SHA-256 and required source inventory verified. Verify source archive digest separately.')
        return
    if args.command == 'check-egress':
        check_egress()
        return
    host()
    installer = Installer()
    installer.parents()
    # Lock an existing root-owned directory without creating a file before confirmation.
    fd = os.open('/var/lib', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.command == 'install':
            account = pwd.getpwnam(args.caller)
            require(account.pw_uid >= 1000 and account.pw_uid != 65534, 'caller must be a non-system local user')
            require(args.builders >= 1 and args.reviewers >= 1 and args.builders + 2 * args.reviewers + 1 <= 32,
                    'positive slot counts must satisfy builders + 2 × reviewers + 1 ≤ 32')
            proxy = proxy_address(args.proxy)
            files = payload(account.pw_uid, args.builders, args.reviewers, proxy, True)
            with open_omp(args.omp, True) as omp:
                verify_omp(omp)
                installer.install(account.pw_uid, args.builders, args.reviewers, proxy, files, omp, vars(args))
        else:
            ancestry(Path(__file__).absolute())
            metadata(Path(__file__).absolute(), stat.S_ISREG, 0)
            state = installer.saved()
            if args.command == 'uninstall':
                require(state and state['phase'] != 'removed', 'no Crew installation to remove')
                print(f'Plan: stop Crew and remove only its unchanged runtime. Keep {HOME}, {LEDGER}, {STATE} and accounts.')
                if confirm('Uninstall Crew?'):
                    installer.remove(state)
            else:
                gateway_step(state, args.command == 'login')
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f'crew install: {exc}')
