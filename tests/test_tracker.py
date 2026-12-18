import concurrent.futures
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch


RUNTIME = Path(__file__).resolve().parents[1] / 'runtime'
SPEC = importlib.util.spec_from_file_location('crew_tracker', RUNTIME / 'crew_tracker.py')
tracker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tracker)


class TrackerTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.home / 'builds'
        self.env = dict(os.environ, HOME=str(self.home))
        lane = self.home / 'bin'
        lane.mkdir()
        self.crew = lane / 'crew-raw'
        shutil.copyfile(RUNTIME / 'crew.sh', self.crew)
        shutil.copyfile(RUNTIME / 'crew_tracker.py', self.home / 'crew_tracker.py')
        self.spec = self.home / 'task.md'
        self.spec.write_text('A local test spec')
        self.real_clock = tracker.time.monotonic_ns
        self.tick = 10_000 * tracker.NANO
        self.enterContext(patch.object(tracker.time, 'monotonic_ns', side_effect=lambda: self.tick))

    def cli(self, *args, ok=True):
        p = subprocess.run(['/bin/bash', self.crew, *args], env=self.env,
                           capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        return p.stdout

    def begin(self, label='sample', number=1):
        folder = self.root / f'{label}-20261212-000000-crew-b11-{number}'
        tracker.begin(folder, label, 'crew-b11', 'codex', '/repo/sample', 'HEAD', 'a' * 40, '', self.spec, os.getpid())
        return folder

    def marker(self, folder, step, *, age, monitor_age):
        marker = tracker.phase(step, dict(tick=self.tick - age * tracker.NANO, at=tracker.stamp()))
        packet = dict(marker, boot=tracker.boot_id(), monitor=self.tick - monitor_age * tracker.NANO)
        tracker.broker_update(folder, packet)
        return packet

    def snapshot(self, check=False):
        report = tracker.boss_report(self.root, 900, check=check)
        row, = report['builds']
        return row, report['queued_questions']

    def stall(self):
        folder = self.begin()
        self.tick += 1020 * tracker.NANO
        self.marker(folder, tracker.MODEL, age=1000, monitor_age=1)
        return folder

    def test_lifecycle_and_operator_dispositions(self):
        folder = self.begin()
        self.assertIn('running', self.cli('status', 'sample'))
        self.cli('close', folder.name, 'set-aside', 'not yet', ok=False)
        self.tick += 120 * tracker.NANO
        tracker.caller_verify(folder)
        tracker.transition(folder, 'landed', result=dict(exit=0, files=3, seconds=120))
        self.cli('mark', 'sample', 'reviewing')
        url = 'https://github.com/example/crew/pull/42'
        self.cli('mark', folder.name, 'pr-open', url)
        self.cli('close', folder.name, 'merged', url)
        detail = self.cli('status', folder.name)
        self.assertRegex(detail, r'(?s)running.*landed.*reviewing.*pr-open.*merged')
        self.assertIn('files changed: 3; exit: 0', detail)
        self.cli('close', folder.name, 'set-aside', 'do not overwrite', ok=False)
        self.assertEqual(tracker.record_history(self.root, [folder]), 1)
        self.assertIn('Added 0 builds', self.cli('history', '--backfill'))
        self.assertEqual(tracker.history(self.root)[folder.name]['seconds'], '120')

    def test_failed_and_interrupted_attempts_can_be_set_aside(self):
        failed = self.begin('failed')
        tracker.transition(failed, 'failed', result=dict(exit=5, files=0, seconds=7))
        self.cli('mark', failed.name, 'reviewing', ok=False)
        self.cli('close', failed.name, 'set-aside', 'collector failed')
        other = self.begin('interrupted')
        record = tracker.load(other)
        record['owner'][2] = 'a different process start'
        tracker.write_json(other / 'state.json', record)
        self.assertIn('interrupted  staging', self.cli('status', other.name))
        self.cli('close', other.name, 'set-aside', 'caller is gone')
        self.assertEqual(tracker.load(other)['events'][-1]['detail'], 'caller is gone')

    def test_unavailable_boot_identity_keeps_live_build_open(self):
        folder = self.stall()
        with patch.object(tracker, 'boot_id', return_value=None):
            self.assertEqual(self.snapshot(check=True)[0]['state'], 'unknown')
            with self.assertRaisesRegex(ValueError, 'cannot change'):
                tracker.transition(folder, 'set-aside')
        self.assertEqual(tracker.load(folder)['events'][-1]['state'], 'running')

    def test_begin_rejects_mutable_ancestor_before_creating_builds(self):
        shared = self.home / 'shared'
        shared.mkdir()
        shared.chmod(0o777)
        nested = shared / 'home'
        nested.mkdir(mode=0o700)
        self.root = nested / 'builds'
        with self.assertRaisesRegex(ValueError, 'unsafe directory ancestor'):
            self.begin()
        self.assertFalse(self.root.exists())

    def test_missing_observation_does_not_block_patch_verification(self):
        folder = self.stall()
        (folder / 'phase.json').unlink()
        self.assertEqual(self.snapshot()[0]['state'], 'unknown')
        tracker.caller_verify(folder)
        self.assertEqual(self.snapshot()[0]['step'], tracker.VERIFY)
        tracker.transition(folder, 'landed')
        self.assertEqual(self.snapshot()[0]['state'], 'terminal')

    def test_history_backfill_uses_exact_id_and_estimates_from_similar_successes(self):
        for i, seconds in enumerate((60, 90, 120), 1):
            folder = self.begin(number=i)
            tracker.transition(folder, 'landed', result=dict(exit=0, files=1, seconds=seconds))
        legacy = self.root / 'old-20261212-000000-crew-b11-7'
        legacy.mkdir(mode=0o700)
        tracker.write_text(legacy / 'spec.md', 'old spec')
        tracker.write_text(legacy / 'meta.txt', 'src: /repo/old\ncrew set: crew-b11\n'
                           'build exit: 5   patch step exit: 5   seconds: 42\nfiles: 0   applies to abc: none\n')
        self.assertIn('Added 4 builds', self.cli('history', '--backfill'))
        self.assertIn('Added 0 builds', self.cli('history', '--backfill'))
        active = self.begin(number=4)
        self.assertIn('median 1.5 min; 3 from same repo and similar spec size', self.cli('status', active.name))
        self.cli('status', 'sample', ok=False)

    def test_passive_samples_and_wall_clock_do_not_move_episode(self):
        folder = self.begin()
        self.tick += 1020 * tracker.NANO
        self.assertEqual(self.snapshot()[0]['state'], 'unknown')  # staging is no longer recent
        with patch.object(tracker, 'stamp', return_value='2099-01-01T00:00:00Z'):
            packet = self.marker(folder, tracker.MODEL, age=1000, monitor_age=25)
            first, _ = self.snapshot()
        self.assertEqual((first['state'], first['seconds_since_progress']), ('stalled', 1000))
        for name in ('build.log', 'partial.md', 'summary.md'):
            (folder / name).write_text('{"step":"checking the patch","state":"terminal"}')
            os.utime(folder / name, (1, 1))
        tracker.broker_update(folder, dict(packet, monitor=self.tick))
        second, _ = self.snapshot()
        self.assertEqual(second['monitor_age_seconds'], 0)
        for key in ('step', 'last_progress_at', 'seconds_since_progress', 'episode_id'):
            self.assertEqual(second[key], first[key])
        with self.assertRaises(ValueError):
            tracker.broker_update(folder, dict(packet, tick=packet['tick'] + 1))
        tracker.broker_update(folder, None)
        self.assertEqual(self.snapshot()[0]['state'], 'unknown')
        (folder / 'phase.json').unlink()
        self.assertEqual(self.snapshot()[0]['reason'], 'phase_unconfirmed')

    def test_stale_sample_recovery_and_collection_get_distinct_episodes(self):
        folder = self.stall()
        first, _ = self.snapshot(check=True)
        self.tick += 90 * tracker.NANO
        self.assertEqual(self.snapshot(check=True)[0]['state'], 'unknown')
        original = tracker.last_phase(folder)
        tracker.broker_update(folder, dict(original, monitor=self.tick, boot=tracker.boot_id()))
        recovered, queued = self.snapshot(check=True)
        self.assertEqual((recovered['episode_id'], queued), (first['episode_id'], 0))
        packet = self.marker(folder, tracker.COLLECTION, age=0, monitor_age=0)
        self.assertEqual(self.snapshot()[0]['state'], 'active')
        self.tick += 900 * tracker.NANO
        tracker.broker_update(folder, dict(packet, monitor=self.tick))
        collection, queued = self.snapshot(check=True)
        self.assertEqual((collection['state'], queued), ('stalled', 1))
        self.assertNotEqual(collection['episode_id'], first['episode_id'])
        tracker.caller_verify(folder)
        self.tick += 900 * tracker.NANO
        self.assertEqual(self.snapshot(check=True)[0]['state'], 'unknown')

    def test_expired_observation_while_waiting_for_inbox_is_not_queued(self):
        self.stall()
        actual_lock = tracker.locked

        def advance(path, **kwargs):
            if path.name == tracker.INBOX:
                self.tick += tracker.MONITOR_MAX_AGE * tracker.NANO
            return actual_lock(path, **kwargs)

        with patch.object(tracker, 'locked', side_effect=advance):
            row, queued = self.snapshot(check=True)
        self.assertEqual((row['state'], queued), ('unknown', 0))
        self.assertEqual(tracker.inbox_items(self.root), [])

    def test_terminal_and_phase_update_win_before_check_takes_build_lock(self):
        folder = self.stall()
        for change in ('verify', 'finish'):
            actual_lock = tracker.locked

            def advance(path, **kwargs):
                with patch.object(tracker, 'locked', actual_lock):
                    if change == 'verify':
                        tracker.caller_verify(folder)
                    else:
                        tracker.transition(folder, 'landed')
                return actual_lock(path, **kwargs)

            with patch.object(tracker, 'locked', side_effect=advance):
                row, queued = self.snapshot(check=True)
            self.assertEqual(queued, 0)
            self.assertEqual(row['state'], 'active' if change == 'verify' else 'terminal')
        tracker.transition(folder, 'reviewing')
        self.tick += 2000 * tracker.NANO
        row, queued = self.snapshot(check=True)
        self.assertEqual((row['state'], row['tracker_state'], row['seconds_since_progress'], queued),
                         ('terminal', 'reviewing', 0, 0))
        self.assertFalse((self.root / tracker.INBOX).exists())

    def test_cli_inbox_permissions_exact_ids_and_durable_recovery(self):
        # Use the same monotonic epoch for subprocess CLI and direct assertions.
        self.tick = self.real_clock() - 1020 * tracker.NANO
        self.assertEqual(json.loads(self.cli('boss', 'status'))['builds'], [])
        self.assertFalse(self.root.exists())
        folder = self.stall()
        expected, queued = self.snapshot()
        self.assertEqual((expected['state'], queued), ('stalled', 0))
        before = {path: path.read_bytes() for path in folder.iterdir()}
        report = json.loads(self.cli('boss', 'status'))
        self.assertEqual(report['builds'][0]['episode_id'], expected['episode_id'])
        self.assertFalse((self.root / tracker.INBOX).exists())
        self.assertEqual({path: path.read_bytes() for path in folder.iterdir()}, before)
        inbox = self.root / tracker.INBOX
        episode = expected['episode_id']
        question = inbox / f'{episode}.json'
        sync_dir = tracker.sync_dir

        def fail_after_rename(path):
            if path == inbox:
                raise OSError('interrupted after rename')
            sync_dir(path)

        with patch.object(tracker, 'sync_dir', side_effect=fail_after_rename), self.assertRaises(OSError):
            self.snapshot(check=True)
        self.assertEqual(json.loads(self.cli('boss', 'check'))['queued_questions'], 0)
        item, = json.loads(self.cli('boss', 'inbox'))
        self.assertEqual((item['build_id'], item['episode_id'], item['decision']), (folder.name, episode, None))
        self.assertEqual(stat.S_IMODE(inbox.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(question.stat().st_mode), 0o600)
        self.cli('boss', 'decide', 'sample', episode, 'continue', ok=False)
        self.cli('boss', 'decide', folder.name, episode, 'manual-stop-restart')
        self.cli('boss', 'decide', folder.name, episode, 'continue', ok=False)
        self.assertEqual(json.loads(self.cli('boss', 'inbox'))[0]['decision'], 'manual-stop-restart')
        self.assertEqual({path: path.read_bytes() for path in folder.iterdir()}, before)
        self.assertEqual(self.snapshot(check=True)[1], 0)
        question.chmod(0o644)
        self.cli('boss', 'inbox', ok=False)
        with self.assertRaisesRegex(ValueError, 'unsafe file'):
            self.snapshot(check=True)

    def test_parallel_checks_store_one_question_and_continue_is_only_a_record(self):
        folder = self.stall()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            counts = list(pool.map(lambda _: self.snapshot(check=True)[1], range(2)))
        self.assertCountEqual(counts, [0, 1])
        item, = tracker.inbox_items(self.root)
        self.cli('boss', 'decide', folder.name, item['episode_id'], 'continue')
        self.assertEqual(tracker.inbox_items(self.root)[0]['decision'], 'continue')
        self.assertEqual(tracker.load(folder)['events'][-1]['state'], 'running')


if __name__ == '__main__':
    unittest.main()
