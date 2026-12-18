import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


RUNTIME = Path(__file__).resolve().parents[1] / 'runtime'
MODEL_FIXTURE = Path(__file__).with_name('model_fixture.py')


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), RUNTIME / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PipelineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='crew-offline-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / 'home'
        self.home.mkdir(mode=0o700)
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.home), 'LC_ALL': 'C', 'TZ': 'UTC',
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
                    'GIT_ALLOW_PROTOCOL': 'file', 'GIT_AUTHOR_NAME': 'Crew Tests',
                    'GIT_AUTHOR_EMAIL': 'tests@localhost', 'GIT_COMMITTER_NAME': 'Crew Tests',
                    'GIT_COMMITTER_EMAIL': 'tests@localhost'}
        self.src = self.root / 'project'
        self.src.mkdir()
        self.git('init', '--quiet', '--template=', '-b', 'main')
        (self.src / 'value.txt').write_text('base\n')
        self.git('add', 'value.txt')
        self.git('commit', '--quiet', '-m', 'base')
        self.base = self.git('rev-parse', 'HEAD').decode().strip()
        self.git('config', '--local', 'remote.origin.url', 'https://invalid.example/never-accessed')
        (self.src / 'value.txt').write_text('dirty operator copy\n')
        (self.src / 'notes.txt').write_text('untracked canary\n')
        self.before = self.git('status', '--porcelain=v1')
        self.spec = self.root / 'spec.md'
        self.spec.write_text('Set the sample value to final.\n')
        self.prepare_runtime()

    def git(self, *args):
        return subprocess.check_output(['/usr/bin/git', '-C', self.src, *args], env=self.env)

    def prepare_runtime(self):
        lib = self.root / 'lib'
        lane = lib / 'bin'
        lane.mkdir(parents=True)
        config, locks = self.root / 'config', self.root / 'locks'
        config.mkdir()
        locks.mkdir()
        for slot in ('crew-r1', 'crew-b1'):
            (locks / slot).touch()
        (self.home / 'rounds.tsv').touch()
        substitutions = {'/usr/local/lib/crew-separated': str(lib), '/run/crew': str(locks),
                         '/etc/crew': str(config), '/var/lib/crew-ledger/rounds.tsv': str(self.home / 'rounds.tsv'),
                         'CONFIG_OWNER_UID = 0': f'CONFIG_OWNER_UID = {os.getuid()}'}
        def relocate(source, destination):
            text = source.read_text()
            for old, new in substitutions.items():
                text = text.replace(old, new)
            destination.write_text(text)
            destination.chmod(0o700)

        for name in ('crew-pipeline.py', 'crew-doctor.py', 'crew_tracker.py'):
            relocate(RUNTIME / name, lib / name)
        shutil.copyfile(RUNTIME / 'review-judge.json', config / 'review-judge.json')
        (config / 'review-judge.json').chmod(0o600)
        shutil.copyfile(MODEL_FIXTURE, lib / 'crew-request.py')
        # The production pool deliberately refuses /tmp ancestors. The fixture
        # reserves one local slot per role without needing installed accounts.
        (lib / 'crew_pool.py').write_text('import sys\nif len(sys.argv) == 1:\n    print("1 1")\n')
        names = {'crew-pipeline-entry.sh': 'crew', 'crew.sh': 'crew-raw', 'outside-build.sh': 'outside-build-raw',
                 'crew-pipeline-outside.sh': 'outside-build', 'stage-repo.sh': 'stage-repo',
                 'second-opinion.sh': 'second-opinion', 'codex-review.sh': 'codex-review',
                 'review-core.sh': 'review-core', 'review-judge.py': 'review-judge',
                 'review-rounds.py': 'review-rounds', 'review-merge.py': 'review-merge'}
        for source, name in names.items():
            relocate(RUNTIME / source, lane / name)
        self.crew = lane / 'crew'

    def run_crew(self, *args):
        return subprocess.run([self.crew, *args], cwd=self.src, env=self.env, capture_output=True, text=True, timeout=20)

    def start(self):
        result = self.run_crew('build', '--src', self.src, '--ref', self.base, '--spec', self.spec, '--name', 'sample')
        output = json.loads(result.stdout.splitlines()[-1])
        return result, Path(output['receipt'])

    def source_unchanged(self):
        self.assertEqual(self.git('rev-parse', 'HEAD').decode().strip(), self.base)
        self.assertEqual(self.git('status', '--porcelain=v1'), self.before)
        self.assertEqual((self.src / 'value.txt').read_text(), 'dirty operator copy\n')

    def test_build_fix_local_drafts_and_explicit_second_round(self):
        result, receipt = self.start()
        first = receipt.parent
        self.assertEqual(result.returncode, 0, result.stderr + '\n' + '\n'.join(
            p.read_text() for p in first.glob('*.log')))
        data = json.loads((first / 'pipeline.json').read_text())
        self.assertEqual(data['status'], 'fixed')
        self.assertEqual(data['blocking'], ['C:F1'])
        self.assertEqual(data['rounds'], {'C': 1, 'S': 1})
        self.assertNotEqual(data['final'], data['build'])
        patch_text = (first / 'patch.diff').read_text()
        self.assertIn('-base\n+final\n', patch_text)
        self.assertNotIn('operator copy', patch_text)
        self.assertIn('future logging change', (first / 'round1-issue-S-F1.md').read_text())
        self.assertIn('Operator next steps', receipt.read_text())
        self.assertEqual((self.home / 'judge-calls').read_text().splitlines(), ['in', 'out1'])
        calls = (self.home / 'model-calls').read_text().splitlines()
        self.assertCountEqual(calls, [f'build {self.base}', f'build {data["build"]}',
                                      f'codex {data["build"]}', f'codex-security {data["build"]}'])
        second = self.run_crew('build', '--round2', receipt)
        self.assertEqual(second.returncode, 0, second.stderr + '\n' + '\n'.join(
            p.read_text() for p in first.glob('round2*.log')))
        self.assertIn('future logging change', (first / 'round2-issue-S-F1.md').read_text())
        self.assertEqual(json.loads((first / 'pipeline.json').read_text())['round2']['rounds'], {'C': 2, 'S': 2})
        after = (self.home / 'model-calls').read_text().splitlines()
        self.assertCountEqual(after[len(calls):], [f'codex {data["final"]}', f'codex-security {data["final"]}'])
        self.assertEqual((self.home / 'judge-calls').read_text().splitlines(), ['in', 'out1', 'out2'])
        third = self.run_crew('build', '--round2', receipt)
        self.assertNotEqual(third.returncode, 0)
        self.assertIn('no third pass', third.stderr)
        self.assertEqual((self.home / 'model-calls').read_text().splitlines(), after)
        self.source_unchanged()

    def test_build_only_records_landed_and_failed_results(self):
        args = ('build', '--build-only', '--src', self.src, '--ref', self.base, '--spec', self.spec)
        for label, code in [('successful', 0), ('failed', 42)]:
            with self.subTest(label=label):
                if code:
                    (self.home / 'fail-build').touch()
                result = self.run_crew(*args, '--name', label)
                self.assertEqual(result.returncode, code, result.stderr + result.stdout)
                folder, = (self.home / 'builds').glob(label + '-*')
                detail = self.run_crew('status', folder.name)
                self.assertEqual(detail.returncode, 0, detail.stderr)
                self.assertIn('failed' if code else 'landed', detail.stdout)
                report = json.loads(self.run_crew('boss', 'check').stdout)
                row = next(row for row in report['builds'] if row['build_id'] == folder.name)
                self.assertEqual((row['state'], report['queued_questions']), ('terminal', 0))
        self.source_unchanged()
        self.assertIn('Recent reviews:', self.run_crew('status').stdout)

    def test_missing_review_answer_voids_its_round_and_withholds_patch(self):
        (self.home / 'no-security-answer').touch()
        result, receipt = self.start()
        self.assertEqual(result.returncode, 75, result.stderr + str(receipt))
        self.assertFalse((receipt.parent / 'patch.diff').exists())
        self.assertIn('No verified combined patch', receipt.read_text())
        self.assertTrue(any(row.split('\t')[2] == 'void' and row.split('\t')[-2] == 'security'
                            for row in (self.home / 'rounds.tsv').read_text().splitlines()))
        self.source_unchanged()

    def test_stage_keeps_only_pinned_objects_and_no_host_config(self):
        self.git('checkout', '-q', '-b', 'unrelated')
        (self.src / 'value.txt').write_text('unrelated branch canary\n')
        self.git('add', 'value.txt')
        self.git('commit', '-q', '-m', 'unrelated')
        extra = self.git('rev-parse', 'HEAD').decode().strip()
        dst = self.root / 'scratch'
        subprocess.run(['/bin/bash', '-euo', 'pipefail', '-c', 'source "$1"; stage_repo "$2" "$3" "$4"',
                        '_', RUNTIME / 'stage-repo.sh', self.src, self.base, dst], env=self.env, check=True, timeout=5)
        self.assertEqual((dst / 'value.txt').read_text(), 'base\n')
        self.assertFalse((dst / 'notes.txt').exists())
        self.assertNotIn('origin', (dst / '.git/config').read_text())
        absent = subprocess.run(['/usr/bin/git', '-C', dst, 'cat-file', '-e', extra], env=self.env, capture_output=True)
        self.assertNotEqual(absent.returncode, 0)


class BrokerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.request = load('crew-request')
        cls.model = load('crew-model')

    def test_broker_checks_kernel_peer_before_dispatch(self):
        client, server = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with client, server:
            with patch.object(self.request, 'caller_uid', return_value=os.getuid() + 1):
                client.sendall(b'{"op":"check"}')
                self.request.serve(server, run=lambda *_: self.fail('untrusted peer reached dispatch'))
                self.assertIn('error', json.loads(client.recv(4096)))
            with patch.object(self.request, 'caller_uid', return_value=os.getuid()):
                client.sendall(b'{"op":"check"}')
                self.request.serve(server, run=lambda _, req, fds: [req['op'], len(fds)])
                self.assertEqual(json.loads(client.recv(4096)), {'status': ['check', 0]})

    def test_rpc_separates_broker_observations_from_artifacts_and_reports_eof(self):
        script = """
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('crew_request', sys.argv[1])
request = importlib.util.module_from_spec(spec)
spec.loader.exec_module(request)
request.RUN = pathlib.Path(sys.argv[2])
observations = []
rc = request.rpc({'op': 'check'}, outputs=[1, 2], progress=observations.append)[0]
assert observations == [None, {'step': 'trusted'}, None], observations
sys.exit(rc)
"""
        def dispatch(_, req, fds):
            self.assertEqual(req, {'op': 'check'})
            self.assertEqual(len(fds), 3)
            for fd, text in zip(fds, (b'patch bytes', b'diagnostic bytes')):
                os.write(fd, text)
            os.write(fds[2], b'not a progress packet\n')
            os.write(fds[2], b'{"step":')
            os.write(fds[2], b'"trusted"}\n')
            return [0, 0]

        with tempfile.TemporaryDirectory(prefix='crew-rpc-') as tmp, \
                socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
            server.bind(str(Path(tmp) / 'request.sock'))
            server.listen()
            server.settimeout(5)
            env = {'PATH': '/usr/bin:/bin', 'HOME': tmp}
            with subprocess.Popen(['/usr/bin/python3', '-IB', '-c', script, RUNTIME / 'crew-request.py', tmp],
                                  env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    conn, _ = server.accept()
                    with conn, patch.object(self.request, 'caller_uid', return_value=os.getuid()):
                        self.request.serve(conn, run=dispatch)
                    out, err = client.communicate(timeout=5)
                    self.assertEqual((client.returncode, out, err), (0, b'patch bytes', b'diagnostic bytes'))
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_build_broker_observes_only_model_and_collection_and_keeps_markers(self):
        request = self.request
        tracker = request.crew_tracker
        for import_rc in (0, 42):
            with self.subTest(import_rc=import_rc), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                r, w = os.pipe2(os.O_NONBLOCK)
                self.addCleanup(os.close, r)
                self.addCleanup(os.close, w)
                phases = []

                def launch(conn, tag, user, root, binds, command, io, *, observe=None):
                    self.assertNotIn(w, io)
                    name = command[3]
                    phases.append(name)
                    if name == 'import':
                        self.assertIsNone(observe)
                        self.assertFalse(any('model.sock' in mount for mount in binds))
                        with self.assertRaises(BlockingIOError):
                            os.read(r, 4096)
                        return import_rc
                    observe()
                    return 0

                left, right = socket.socketpair()
                with left, right, patch.object(request, 'STATE', base), patch.object(request, 'root_tree'), \
                        patch.object(request.os, 'chown'), patch.object(request, 'launch', side_effect=launch):
                    status = request.run_job(left, dict(model='codex', duration='', sha='a' * 40),
                                             [10, 11, 12, 13, 14, 15, w], 'job', 'crew-job-b1',
                                             SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()), 'build', base)
                if import_rc:
                    self.assertEqual((phases, status), (['import'], [42, 125]))
                    continue
                self.assertEqual(phases, ['import', 'model', 'partial', 'patch'])
                packets = [json.loads(line) for line in os.read(r, 4096).splitlines()]
                self.assertEqual([p['step'] for p in packets], [tracker.MODEL] * 2 + [tracker.COLLECTION] * 3)
                self.assertIsNone(packets[0]['monitor'])
                self.assertIsNone(packets[2]['monitor'])
                for marker, samples in ((packets[0], packets[1:2]), (packets[2], packets[3:])):
                    for sample in samples:
                        self.assertEqual((sample['tick'], sample['at']), (marker['tick'], marker['at']))
                        self.assertGreaterEqual(sample['monitor'], marker['tick'])

    def test_pool_accepts_multidigit_slot_and_refuses_overcapacity(self):
        pool = self.request.crew_pool
        counts = pool.parse(b'{"builders":11,"reviewers":10}')
        self.assertTrue(pool.allows(counts, 'b', '11'))
        self.assertFalse(pool.allows(counts, 'r', '11'))
        req = dict(op='job', kind='build', slot='crew-b11', model='openai-codex/model', duration='10s', sha='a' * 40)
        with patch.object(pool, 'active', return_value=counts):
            self.assertEqual(self.request.profile(req, {'build': [req['model']]}), 'crew-job-b11')
            with self.assertRaises(ValueError):
                self.request.profile(dict(req, slot='crew-b12'), {'build': [req['model']]})
        with self.assertRaises(ValueError):
            pool.parse(b'{"builders":12,"reviewers":10}')

    def test_gateway_refuses_provider_overrides(self):
        base = {'model': 'model', 'messages': [{'role': 'user', 'content': 'plain text'}]}
        self.assertEqual(self.model.inference(base, 'openai-codex/model')['model'], 'openai-codex/model')
        with self.assertRaises(ValueError):
            self.model.inference(dict(base, base_url='https://invalid.example'), 'openai-codex/model')
        with self.assertRaises(ValueError):
            self.model.inference(dict(base, model='other'), 'openai-codex/model')


if __name__ == '__main__':
    unittest.main()
