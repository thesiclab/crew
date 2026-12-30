"""Synthetic filesystem and systemd boundary; no sudo, live units, network or OMP."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('crew_installer', ROOT / 'install-crew.py')
crew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crew)
CALLER = 1974
PROXY = ('192.0.2.20', 3128)
OMP = b'not a model executable\n'


class SyntheticHost:
    def __init__(self, directory):
        self.installer = crew.Installer(Path(directory))
        self.accounts = {}
        self.active = set()
        self.runtime_properties = {}
        self.acls = {}
        self.endpoints = []
        self.fail_worker = False
        for path in (crew.SYSTEMD, crew.TMPFILES.parent, crew.LIB.parent, crew.COMMAND.parent,
                     crew.STATE.parent, crew.RUN.parent):
            self.installer.path(path).mkdir(parents=True, exist_ok=True)
            for parent in (path, *path.parents):
                self.installer.path(parent).chmod(0o755)

    def __enter__(self):
        self.context = contextlib.ExitStack()
        self.context.__enter__()
        for target, impl in (('system', self.system), ('identity', self.accounts.get),
                             ('metadata', self.metadata), ('ancestry', self.ancestry)):
            self.context.enter_context(patch.object(crew, target, impl))
        self.context.enter_context(patch.object(crew.grp, 'getgrnam', side_effect=KeyError))
        self.context.enter_context(patch.object(crew.pwd, 'getpwuid', return_value=SimpleNamespace(pw_name='caller')))
        self.context.enter_context(patch.object(crew, 'OMP_HASH', hashlib.sha256(OMP).hexdigest()))
        self.context.enter_context(patch.object(crew.os, 'chown'))
        self.context.enter_context(patch.object(crew.os, 'fchown'))
        self.context.enter_context(contextlib.redirect_stdout(io.StringIO()))
        return self

    def __exit__(self, *exc):
        for endpoint in self.endpoints:
            endpoint.close()
        return self.context.__exit__(*exc)

    @staticmethod
    def metadata(path, kind, owner, mode=None):
        # Numeric identities require privilege; preserve actual link/type/mode checks.
        info = path.lstat()
        if not (kind(info.st_mode) and not info.st_mode & 0o022
                and (mode is None or stat.S_IMODE(info.st_mode) == mode)
                and (not stat.S_ISREG(info.st_mode) or info.st_nlink == 1)):
            raise ValueError(f'unsafe path: {path}')
        return info

    def ancestry(self, path):
        for parent in path.parents:
            if parent == self.installer.root:
                return
            self.metadata(parent, stat.S_ISDIR, 0)
        raise ValueError(f'outside synthetic root: {path}')

    def path(self, path):
        return self.installer.path(path)

    def system(self, command, *args, **kwargs):
        name = Path(command).name
        if name == 'systemctl':
            action, *units = args
            if args == ('show', '-p', 'UnitPath', '--value'):
                return '/etc/systemd/system /run/systemd/system /usr/lib/systemd/system\n'
            if action == 'list-units':
                prefix, suffix = units[-1].split('*', 1)
                return ''.join(f'{unit} loaded active running fixture\n' for unit in self.active
                               if unit.startswith(prefix) and unit.endswith(suffix))
            if action == 'show':
                unit = units[-1]
                if '@.' in unit:
                    raise subprocess.CalledProcessError(1, args)
                return crew.fields({
                    'LoadState': 'loaded' if unit == crew.SLICE or unit in self.active else 'not-found',
                    'ActiveState': 'active' if unit in self.active else 'inactive',
                    'FragmentPath': '', 'SourcePath': '', 'DropInPaths': '', 'UnitFileState': '', 'Job': '',
                    **self.runtime_properties.get(unit, {}),
                })
            if action == 'enable':
                self.active.update((*crew.SOCKETS, crew.PROBE))
                for kind, mode, socket_type in (('request', 0o600, socket.SOCK_SEQPACKET),
                                                ('model', 0o660, socket.SOCK_STREAM)):
                    target = self.path(crew.RUN / f'{kind}.sock')
                    endpoint = socket.socket(socket.AF_UNIX, socket_type)
                    self.endpoints.append(endpoint)
                    endpoint.bind(str(target))
                    target.chmod(mode)
            if action == 'disable':
                self.active.clear()
                for kind in ('request', 'model'):
                    self.path(crew.RUN / f'{kind}.sock').unlink(missing_ok=True)
            if action == 'is-active' and units[-1] not in self.active:
                raise subprocess.CalledProcessError(3, args)
            return None
        if name == 'systemd-sysusers':
            for line in Path(args[-1]).read_text().splitlines():
                account = line.split()[1]
                number = 800 + len(self.accounts)
                self.accounts.setdefault(account, [number, number])
            return None
        if name == 'systemd-tmpfiles':
            for line in Path(args[-1]).read_text().splitlines():
                kind, absolute, mode, *_ = line.split()
                dest = self.path(Path(absolute))
                if kind == 'd':
                    dest.mkdir(exist_ok=True)
                else:
                    dest.touch()
                dest.chmod(int(mode, 8))
            return None
        if name == 'setfacl':
            target = args[-1]
            self.acls[target] = args[-2]
            if target.is_file():
                target.chmod(0o640)
            return None
        if name == 'getfacl':
            return self.acls[args[-1]].replace('u:', 'user:') + '\n'
        if name == 'runuser':
            return None
        if name == 'python3' and args[-1] == 'test-worker':
            if self.fail_worker:
                raise subprocess.CalledProcessError(1, args)
            return None
        raise AssertionError((name, args, kwargs))

    def install(self, *, confirm=True, omp=OMP, builders=11, choices=None):
        if choices is None:
            choices = {'default_model': 'openai-codex/gpt-6.2-sol'}  # The synthetic operator's selection.
        files = crew.payload(CALLER, builders, 2, PROXY, False)
        # System socket ownership is synthetic; the real UNIX socket, its mode and all other
        # lifecycle operations are tested on disk rather than mocked.
        actual_stat = Path.lstat

        def owners(path):
            info = actual_stat(path)
            if path == self.path(crew.RUN / 'request.sock'):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=CALLER, st_gid=0)
            if path == self.path(crew.RUN / 'model.sock'):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_gid=self.accounts['crew-model'][1])
            return info

        with patch.object(crew, 'confirm', return_value=confirm), patch.object(Path, 'lstat', owners):
            self.installer.parents()
            self.installer.install(CALLER, builders, 2, PROXY, files, io.BytesIO(omp), choices)


class InstallerTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix='crew-test-'))
        self.host = self.enterContext(SyntheticHost(directory))

    def test_staged_roles_survive_explicit_default_with_retained_and_cli_precedence(self):
        files = crew.payload(CALLER, 1, 1, PROXY, False)
        path = crew.CONFIG / 'review-judge.json'
        cfg = json.loads(files[path][0])
        sol, astra = 'openai-codex/gpt-6.2-sol', 'openai-codex/gpt-6.2-astra'
        cfg.update(build_model=sol, security_model=sol, judge_model=sol)
        files[path] = (json.dumps(cfg).encode(), files[path][1])
        result = crew.configure_models(files, {'model_choices': {'security_model': astra, 'judge_model': astra}},
                                       {'default_model': astra, 'judge_model': sol})
        self.assertEqual(result, dict(default_model=astra, build_model=sol, security_model=astra, judge_model=sol))

    def test_fresh_install_requires_default_or_every_role_before_writing(self):
        model = 'openai-codex/gpt-6.2-astra'
        roles = {key: model for key in crew.ROLE_MODELS.values()}
        for choices in ({}, {k: v for k, v in roles.items() if k != 'judge_model'}):
            with self.subTest(choices=choices), self.assertRaisesRegex(ValueError, 'specify --model-id'):
                self.host.install(choices=choices)
            self.assertIsNone(self.host.installer.saved())
            self.assertFalse(self.host.path(crew.CONFIG).exists())
        self.host.install(choices=roles)
        config = json.loads(self.host.path(crew.CONFIG / 'review-judge.json').read_bytes())
        self.assertNotIn('default_model', config)
        self.assertEqual({key: config[key] for key in roles}, roles)

    def test_recognized_legacy_stock_selection_survives_reinstall(self):
        self.host.install()
        old = self.host.installer.saved()
        self.host.installer.remove(old)
        old.pop('model_choices')
        old['files'][str(crew.CONFIG / 'review-judge.json')][0] = crew.LEGACY_STOCK_JUDGE
        self.host.installer.save(old)
        self.host.install(choices={})
        self.assertEqual(self.host.installer.saved()['model_choices'], {'default_model': 'openai-codex/gpt-6.2-sol'})

    def test_model_choices_survive_reinstall_without_widening_role_policy(self):
        choices = dict(default_model='openai-codex/gpt-6.2-astra', build_model='openai-codex/gpt-6.1-sol')
        with self.assertRaisesRegex(ValueError, 'codex-security model not admitted'):
            self.host.install(choices={**choices, 'security_model': choices['build_model']})
        self.assertFalse(self.host.path(crew.CONFIG).exists())
        self.host.install(choices=choices)
        self.host.installer.remove(self.host.installer.saved())
        self.host.install(choices={})
        config = json.loads(self.host.path(crew.CONFIG / 'review-judge.json').read_bytes())
        self.assertEqual({k: config[k] for k in choices}, choices)
        self.assertNotIn('security_model', config)
        self.assertEqual(self.host.path(crew.LIB / 'crew-model-policy.json').read_bytes(),
                         (ROOT / 'runtime/crew-model-policy.json').read_bytes())

    def test_custom_legacy_journal_needs_explicit_choices(self):
        self.host.install()
        old = self.host.installer.saved()
        old.pop('model_choices')  # Older approved config, no original contents in its journal.
        self.host.installer.remove(old)
        old['files'][str(crew.CONFIG / 'review-judge.json')][0] = crew.sha(b'old custom configuration')
        self.host.installer.save(old)
        with self.assertRaisesRegex(ValueError, 'specify all four role choices'):
            self.host.install(choices={})
        self.assertFalse(self.host.path(crew.CONFIG).exists())

    def test_lifecycle_preserves_roles_and_existing_data(self):
        self.host.install()
        saved = self.host.installer.saved()
        self.assertEqual(saved['phase'], 'installed')
        self.assertEqual(self.host.path(crew.CONFIG / 'caller.uid').read_text(), f'{CALLER}\n')
        self.assertEqual(self.host.path(crew.COMMAND).readlink(), crew.LIB / 'bin/crew')
        tracker = self.host.path(crew.LIB / 'crew_tracker.py')
        self.assertEqual(tracker.stat().st_mode & 0o777, 0o644)
        self.assertTrue(self.host.path(crew.RUN / 'state/crew-job-b11.lock').is_file())
        self.assertFalse(self.host.path(crew.RUN / 'state/crew-job-b12.lock').exists())
        ledger = self.host.path(crew.LEDGER / 'rounds.tsv')
        ledger.write_text('a recorded review\n')
        home_file = self.host.path(crew.HOME / 'unrelated-local-file')
        home_file.write_text('retained state, not a credential\n')
        before = ledger.stat().st_ino
        self.host.installer.remove(saved)
        self.assertFalse(self.host.path(crew.COMMAND).is_symlink())
        self.assertFalse(self.host.path(crew.LIB).exists())
        self.assertFalse(self.host.path(crew.RUN).exists())
        self.assertFalse(self.host.active)
        self.assertEqual(self.host.installer.saved()['phase'], 'removed')
        self.host.install(builders=2)
        self.assertEqual(ledger.read_text(), 'a recorded review\n')
        self.assertEqual(ledger.stat().st_ino, before)
        self.assertTrue(home_file.is_file())
        self.assertFalse(self.host.path(crew.RUN / 'state/crew-job-b11.lock').exists())

    def test_refusal_does_not_change_host(self):
        self.host.install(confirm=False)
        self.assertIsNone(self.host.installer.saved())
        self.assertFalse(self.host.path(crew.LIB).exists())
        before = self.host.path(crew.RUN)
        before.symlink_to('/foreign-runtime')
        with self.assertRaisesRegex(ValueError, 'refusing to replace existing path'):
            self.host.install()
        self.assertEqual(before.readlink(), Path('/foreign-runtime'))
        self.assertIsNone(self.host.installer.saved())

    def test_refuses_nonvacant_slice_even_without_files_on_disk(self):
        for field, value in (('LoadState', 'masked'), ('ActiveState', 'active'), ('Job', '42'),
                             ('FragmentPath', '/formerly/crewmodel.slice'),
                             ('SourcePath', '/formerly/a-generator-input'),
                             ('DropInPaths', '/formerly/override.conf'), ('UnitFileState', 'transient')):
            with self.subTest(field=field):
                self.host.runtime_properties[crew.SLICE] = {field: value}
                with self.assertRaisesRegex(ValueError, 'refusing to replace existing unit: crewmodel.slice'):
                    self.host.install()
        self.assertIsNone(self.host.installer.saved())

    def test_refuses_conflicting_units_and_drop_ins_in_other_load_paths(self):
        for relative, target, expected in (
            ('crewmodel.slice', None, 'crewmodel.slice'),
            ('crewmodel.slice.d/override.conf', None, 'crewmodel.slice'),
            ('crew-request@.service', '/dev/null', 'crew-request@.service'),
            ('crew-request@.service.d/override.conf', None, 'crew-request@.service'),
            ('crew-request@old.service', '/missing-fragment', 'crew-request@.service'),
            ('crew-request@old.service.d/override.conf', None, 'crew-request@.service'),
            ('crew-.service.d/defaults.conf', None, 'crew-egress-check.service'),
            ('socket.d/defaults.conf', None, 'crew-request.socket'),
        ):
            with self.subTest(relative=relative):
                path = self.host.path(Path('/run/systemd/system') / relative)
                path.parent.mkdir(parents=True, exist_ok=True)
                if target is None:
                    path.write_text('[Unit]\nDescription=foreign unit configuration\n')
                else:
                    path.symlink_to(target)
                with self.assertRaisesRegex(ValueError, 'refusing to replace existing unit: ' + expected):
                    self.host.install()
                self.assertTrue(os.path.lexists(path))
                path.unlink()
        self.assertIsNone(self.host.installer.saved())

    def test_refuses_running_instance_without_files_on_disk(self):
        unit = 'crew-model@old.service'
        self.host.active.add(unit)
        with self.assertRaisesRegex(ValueError, 'refusing to replace existing unit: crew-model@.service'):
            self.host.install()
        self.assertIn(unit, self.host.active)
        self.assertIsNone(self.host.installer.saved())

    def test_failed_worker_isolation_rolls_back_activated_units(self):
        self.host.fail_worker = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.host.install()
        self.assertFalse(self.host.active)
        self.assertFalse(self.host.path(crew.RUN).exists())
        self.assertFalse(self.host.path(crew.LIB).exists())
        self.assertFalse(self.host.path(crew.SYSTEMD / 'crew-request.socket').exists())
        self.assertEqual(self.host.installer.saved()['phase'], 'removed')
        self.assertTrue(self.host.path(crew.LEDGER / 'rounds.tsv').exists())

    def test_bad_omp_never_activates_units(self):
        with self.assertRaisesRegex(ValueError, 'pinned OMP checksum mismatch'):
            self.host.install(omp=b'not the verified input')
        self.assertFalse(self.host.path(crew.LIB / 'omp').exists())
        self.assertFalse(self.host.path(crew.HOME).exists())
        self.assertFalse(self.host.active)

    def test_modified_managed_file_blocks_removal_without_stopping_services(self):
        self.host.install()
        modified = self.host.path(crew.CONFIG / 'crew-pool.active.json')
        modified.write_text('{"builders":1,"reviewers":1}\n')
        with self.assertRaisesRegex(ValueError, 'managed file changed'):
            self.host.installer.remove(self.host.installer.saved())
        self.assertEqual(json.loads(modified.read_text())['builders'], 1)
        self.assertEqual(self.host.active, {*crew.SOCKETS, crew.PROBE})
        self.assertTrue(self.host.path(crew.COMMAND).is_symlink())


class EgressTest(unittest.TestCase):
    LEAF = '/crewmodel.slice/crew-egress-check.service'
    ATTACHED = '[{"id":41,"attach_type":"cgroup_inet_egress"},{"id":42,"attach_type":"cgroup_inet_ingress"}]'

    def test_verifies_programs_attached_to_the_probe_leaf_not_the_slice(self):
        def list_programs(*args, **kwargs):
            # The slice has IP rules but Noble's bpftool prints a newline for no
            # attachments; systemd attaches the compiled rules to the service.
            if args[1:] == ('-j', 'cgroup', 'show', '/sys/fs/cgroup' + self.LEAF):
                return self.ATTACHED
            return '\n'

        with (patch.object(Path, 'read_text', return_value=f'0::{self.LEAF}\n'),
              patch.object(crew.shutil, 'which', return_value='/usr/sbin/bpftool'),
              patch.object(crew, 'system', side_effect=list_programs)):
            crew.check_egress()

    def test_refuses_a_probe_outside_the_gateway_cgroup(self):
        with (patch.object(Path, 'read_text', return_value='0::/system.slice/crew-egress-check.service\n'),
              patch.object(crew, 'system', return_value=self.ATTACHED),
              self.assertRaisesRegex(ValueError, 'must run in /crewmodel.slice/')):
            crew.check_egress()

    def test_refuses_missing_or_unattached_proxy_filters(self):
        with (patch.object(Path, 'read_text', return_value=f'0::{self.LEAF}\n'),
              patch.object(crew.shutil, 'which', return_value='/usr/sbin/bpftool'),
              patch.object(crew, 'system') as run):
            for output in ('\n', '[]', '[{"id":42,"attach_type":"cgroup_inet_ingress"}]',
                           '[{"id":42,"attach_type":"cgroup_inet_ingress"},{"id":0,"attach_type":"egress"}]'):
                with self.subTest(output=output), self.assertRaisesRegex(ValueError, 'lacks kernel ingress/egress filters'):
                    run.return_value = output
                    crew.check_egress()
            for output in ('null', '{broken'):
                with self.subTest(output=output), self.assertRaises(ValueError):
                    run.return_value = output
                    crew.check_egress()

    def test_refuses_invalid_proxy_addresses(self):
        for address in ('localhost:3128', '127.0.0.1:3128', '0.0.0.0:3128', '192.0.2.20:0', '192.0.2.20:65536'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                crew.proxy_address(address)


if __name__ == '__main__':
    unittest.main()
