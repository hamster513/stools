import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
import uuid
import zipfile

ROOT = Path(__file__).parents[1] / 'web_stack_fingerprint'
spec = importlib.util.spec_from_file_location('external_collect_bundle', ROOT / 'collect_bundle.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class CollectionTests(unittest.TestCase):
    def run_kit(self, size, exit_code=0, nested=False):
        with tempfile.TemporaryDirectory() as directory:
            output_dir = Path(directory)
            root = output_dir / 'scanner' if nested else output_dir
            root.mkdir(exist_ok=True)
            targets = [f'https://web-{i}.example.org/' for i in range(size)]
            manifest = {'schema': 'stools.external-domains.collection/v1', 'bundle_id': str(uuid.uuid4()),
                        'targets': targets, 'domains': ['example.org'], 'scanner_sha256': {}}
            (root / 'manifest.json').write_text(json.dumps(manifest))
            (root / 'urls.txt').write_text('\n'.join(targets) + '\n')
            calls = []
            class Process:
                def __init__(self, args, **kwargs):
                    urls = Path(args[args.index('--input') + 1]).read_text().splitlines()
                    assert Path(args[args.index('--scope-input') + 1]).read_text().splitlines() == targets
                    report = Path(args[args.index('--jsonl') + 1])
                    report.write_text(''.join(json.dumps({'input_index': i, 'target': t, 'scan_status': 'completed', 'http': {'status_code': 200}}) + '\n' for i, t in enumerate(urls)))
                    self.urls = urls
                    self.assertions = '--confirm-authorized' in args
                    calls.append(urls)
                    Path(args[args.index('--output') + 1]).write_text(json.dumps({'sites': [{'target': t} for t in urls]}))
                def wait(self, timeout=None): return exit_code
                def poll(self): return exit_code
            with patch.object(runner.subprocess, 'Popen', Process):
                code = runner.collect(root, output_dir=output_dir)
            self.assertTrue((root / 'runs').is_dir())
            archives = list(output_dir.glob('external-domains-results-*.zip'))
            self.assertEqual(len(archives), 1)
            with zipfile.ZipFile(archives[0]) as z:
                reports = json.loads(z.read('manifest.json'))
                found = [site['target'] for name in reports['reports'] for site in json.loads(z.read(name))['sites']]
                self.assertEqual(reports['bundle_id'], manifest['bundle_id'])
                self.assertEqual(set(z.namelist()), {'manifest.json', *reports['reports']})
            return code, calls, found, reports

    def test_live_progress_and_heartbeat_before_child_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'progress.jsonl'
            targets = ['https://one.example.org/', 'https://two.example.org/']
            child_code = """import json,sys,time
from pathlib import Path
with Path(sys.argv[1]).open('w') as stream:
 line=json.dumps({'input_index':0,'target':'https://one.example.org/','scan_status':'partial','http':{'status_code':200}})+'\\n'
 stream.write(line[:20]);stream.flush();time.sleep(.12)
 stream.write(line[20:]);stream.flush();time.sleep(.2)
 stream.write(line);stream.flush()
 stream.write(json.dumps({'input_index':1,'target':'https://two.example.org/','scan_status':'skipped','http':{'status_code':302,'redirects':[{'to_url':'https://main.example.net/'}]}})+'\\n');stream.flush()
"""
            child = subprocess.Popen([sys.executable, '-u', '-c', child_code, str(path)])
            messages = []
            try:
                with patch.object(runner, 'HEARTBEAT_SECONDS', .03), patch('builtins.print', side_effect=lambda message, **kw: messages.append((message, child.poll()))):
                    code, done = runner.wait_with_progress(child, path, targets, 0, 2, time.monotonic())
                self.assertEqual((code, done), (0, 2))
                self.assertGreaterEqual(sum('[0/2' in message and state is None for message, state in messages), 2)
                self.assertTrue(any('[1/2' in message and 'HTTP 200' in message and state is None for message, state in messages))
                self.assertEqual(sum('HTTP 200' in message for message, _ in messages), 1)
                self.assertTrue(any('[2/2' in message for message, _ in messages))
                self.assertTrue(any('перенаправление на https://main.example.net/' in message for message, _ in messages))
            finally:
                if child.poll() is None:child.kill()
                child.wait()

    def test_nested_kit_leaves_final_archive_beside_start(self):
        code, _, found, _ = self.run_kit(2, nested=True)
        self.assertEqual(code, 0)
        self.assertEqual(len(found), 2)

    def test_batching_does_not_drop_targets(self):
        code, calls, found, manifest = self.run_kit(205)
        self.assertEqual(code, 0)
        self.assertEqual([len(c) for c in calls], [100, 100, 5])
        self.assertEqual(len(set(found)), 205)
        self.assertFalse(manifest['interrupted'])

    def test_interrupted_scan_still_packages_partial_reports(self):
        code, calls, found, manifest = self.run_kit(205, 130)
        self.assertEqual(code, 130)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(found), 100)
        self.assertTrue(manifest['interrupted'])

    def test_modified_scope_rejected_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'manifest.json').write_text(json.dumps({'schema': 'stools.external-domains.collection/v1', 'targets': ['https://allowed.example.org/']}))
            (root / 'urls.txt').write_text('https://outside.example.org/\n')
            with patch.object(runner.subprocess, 'Popen') as launch, self.assertRaises(ValueError):
                runner.collect(root)
            launch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
