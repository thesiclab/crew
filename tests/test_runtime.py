import asyncio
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
from unittest.mock import AsyncMock, patch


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
        self.config = config / 'review-judge.json'
        fixture_config = json.loads((RUNTIME / self.config.name).read_bytes())
        fixture_config['default_model'] = 'openai-codex/gpt-6.2-sol'
        self.config.write_text(json.dumps(fixture_config))
        self.config.chmod(0o600)
        self.policy = lib / 'crew-model-policy.json'
        shutil.copyfile(RUNTIME / self.policy.name, self.policy)
        self.catalog = lib / 'fixture-catalog.json'
        self.catalog.write_text(json.dumps(sorted({m for ms in json.loads(self.policy.read_bytes()).values() for m in ms})))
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

    def start(self, *flags):
        result = self.run_crew('build', '--src', self.src, '--ref', self.base, '--spec', self.spec, '--name', 'sample', *flags)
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

    def test_alternative_run_pins_builder_fix_reviews_and_judge(self):
        # Integrators use the installed CLI's capability notice before disclosing a spec.
        help_text = self.run_crew('build', '--help')
        self.assertIn('pin builder, reviewers and judge', ' '.join(help_text.stdout.split()))
        alt = 'fixture/other-model'
        # Only this synthetic broker supports the extra provider; no production grant is changed.
        policy = json.loads(self.policy.read_bytes())
        for models in policy.values():
            models.append(alt)
        self.policy.write_text(json.dumps(policy))
        self.catalog.write_text(json.dumps([alt]))
        result, receipt = self.start('--model-id', alt)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual((self.home / 'selected-models').read_text().splitlines(),
                              [f'{role} {alt}' for role in ('build', 'build', 'judge', 'judge', 'codex', 'codex-security')])
        self.assertIn(f'model={alt} commit={self.base}', (receipt.parent / 'build.log').read_text())
        self.assertIn(f'General review ({alt}): exit 0', (receipt.parent / 'round1.md').read_text())
        self.assertIn(f'Selected judge model: {alt}', receipt.read_text())
        second = self.run_crew('build', '--round2', receipt)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn(f'Security review ({alt}): exit 0', (receipt.parent / 'round2.md').read_text())
        self.assertEqual({row.split()[1] for row in (self.home / 'selected-models').read_text().splitlines()}, {alt})

    def test_inherit_default_but_keep_explicit_role_and_refuse_unadmitted_run(self):
        default, judge = 'openai-codex/gpt-6.2-astra', 'openai-codex/gpt-6.1-sol'
        cfg = json.loads(self.config.read_bytes())
        cfg.update(default_model=default, judge_model=judge)
        self.config.write_text(json.dumps(cfg))
        refused, _ = self.start('--model-id', judge)  # Security does not grant this model.
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('not admitted for codex-security', refused.stderr)
        self.assertFalse((self.home / 'selected-models').exists())
        result, receipt = self.start()
        self.assertEqual(result.returncode, 0, result.stderr)
        observed = (self.home / 'selected-models').read_text().splitlines()
        self.assertEqual(set(observed), {f'{role} {default}' for role in ('build', 'codex', 'codex-security')} | {f'judge {judge}'})
        self.assertIn(f'Selected judge model: {judge}', receipt.read_text())

    def test_unavailable_selected_judge_pauses_before_reviewers(self):
        cfg = json.loads(self.config.read_bytes())
        cfg['judge_model'] = 'openai-codex/gpt-6.1-sol'
        self.config.write_text(json.dumps(cfg))
        self.catalog.write_text(json.dumps([cfg['default_model']]))
        result, receipt = self.start()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.home / 'selected-models').read_text().splitlines(), [f"build {cfg['default_model']}"])
        self.assertIn('review paused', (receipt.parent / 'round1.log').read_text())
        self.assertFalse((receipt.parent / 'patch.diff').exists())

    def test_empty_legacy_model_flag_refuses_before_build(self):
        result = self.run_crew('build', '--build-only', '--src', self.src, '--ref', self.base, '--spec', self.spec,
                               '--model', '')
        self.assertEqual(result.returncode, 2)
        self.assertIn('--model needs a value', result.stderr)
        self.assertFalse((self.home / 'selected-models').exists())

    def test_legacy_retry_requires_unanswered_protected_ledger_even_without_local_evidence(self):
        result, receipt = self.start()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = receipt.parent / 'pipeline.json'
        state = json.loads(path.read_bytes())
        del state['models']
        state['round2'] = {'status': 'started'}
        path.write_text(json.dumps(state))
        args = ('build', '--round2', receipt, '--model-id', 'openai-codex/gpt-6.2-astra')
        second = self.run_crew(*args)
        self.assertEqual(second.returncode, 0, second.stderr)
        # Simulate a legacy failed receipt with no local evidence; the ledger still has the answers.
        state['round2'] = {'status': 'failed'}
        path.write_text(json.dumps(state))
        (receipt.parent / 'role-evidence').rename(receipt.parent / 'saved-evidence')
        calls = (self.home / 'selected-models').read_bytes()
        denied = self.run_crew(*args)
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn('ledger cannot confirm an unanswered second pass', denied.stderr)
        self.assertEqual((self.home / 'selected-models').read_bytes(), calls)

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
        self.assertEqual((self.home / 'judge-calls').read_text().splitlines(), ['in'])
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
import asyncio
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

    def test_native_catalog_checked_before_prompt_and_provider_never_substituted(self):
        selected = 'openai-codex/gpt-6.2-astra'
        body = {'model': 'gpt-6.2-astra', 'messages': [{'role': 'user', 'content': 'fixture'}]}
        request = self.model.inference(body, selected)
        native = AsyncMock(side_effect=[(200, {'data': [{'id': selected}]}), (200, {'choices': []})])
        with patch.object(self.model, 'native', native):
            self.assertEqual(asyncio.run(self.model.infer_selected(request, lambda: selected)), (200, {'choices': []}))
            self.assertEqual([call.args for call in native.await_args_list], [('/v1/models',), ('/v1/chat/completions', request)])
        with patch.object(self.model, 'native', AsyncMock(return_value=(200, {'data': [{'id': selected}]}))) as native:
            with self.assertRaises(PermissionError):
                asyncio.run(self.model.infer_selected(request, lambda: 'openai-codex/changed'))
            native.assert_awaited_once_with('/v1/models')
        with patch.object(self.model, 'native', AsyncMock(return_value=(200, {'data': [{'id': 'other/gpt-6.2-astra'}]}))) as native:
            with self.assertRaises(PermissionError):
                asyncio.run(self.model.infer_selected(request, lambda: selected))
            native.assert_awaited_once_with('/v1/models')
            with self.assertRaises(PermissionError):
                asyncio.run(self.model.infer_selected(dict(request, model='other/gpt-6.2-astra'), lambda: selected))
            native.assert_awaited_once_with('/v1/models')

    def test_gateway_refuses_provider_overrides(self):
        base = {'model': 'model', 'messages': [{'role': 'user', 'content': 'plain text'}]}
        self.assertEqual(self.model.inference(base, 'openai-codex/model')['model'], 'openai-codex/model')
        with self.assertRaises(ValueError):
            self.model.inference(dict(base, base_url='https://invalid.example'), 'openai-codex/model')
        with self.assertRaises(ValueError):
            self.model.inference(dict(base, model='other'), 'openai-codex/model')


if __name__ == '__main__':
    unittest.main()
