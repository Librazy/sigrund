"""Compile runtime fault gates without requiring a privileged daemon."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock


RUNTIME = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'verify-runtime.py'))


class RuntimeGateTests(unittest.TestCase):
    def test_complete_jsonl_records_waits_for_newlines_and_rejects_corrupt_complete_lines(self):
        reader = RUNTIME['complete_jsonl_records']
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'audit.jsonl'
            self.assertEqual(reader(path), [])
            path.write_bytes(b'')
            self.assertEqual(reader(path), [])

            lines = (
                '{"event":"SOCKET_ADMITTED","worker_task":1}\n'
                '{"event":"PRIVATE_OUTCOME","detail":"λ"}\n'
            ).encode('utf-8')
            expected = [
                {'event': 'SOCKET_ADMITTED', 'worker_task': 1},
                {'event': 'PRIVATE_OUTCOME', 'detail': 'λ'},
            ]
            completed = 0
            with path.open('wb') as handle:
                for byte in lines:
                    handle.write(bytes([byte]))
                    handle.flush()
                    if byte == ord('\n'):
                        completed += 1
                    self.assertEqual(reader(path), expected[:completed])

            # An unfinished trailing write (including a split UTF-8 byte) must
            # not fail or hide already completed records.
            with path.open('ab') as handle:
                handle.write(b'{"event":"PARTIAL","detail":"\xce')
                handle.flush()
            self.assertEqual(reader(path), expected)
            self.assertEqual(reader(path, offset=len(lines.splitlines(keepends=True)[0])), expected[1:])

            # A newline-terminated malformed line is still rejected.
            path.write_bytes(b'{"event":\n')
            with self.assertRaises(json.JSONDecodeError):
                reader(path)

    def test_fault_gates_compile_and_are_passed_to_daemon(self):
        for durable, mode in ((False, 'clone-after'), (True, 'commit-before')):
            with self.subTest(durable=durable), tempfile.TemporaryDirectory() as directory:
                fixture = Mock(base=Path(directory))
                gate = RUNTIME['Gate'](fixture, mode, durable=durable)
                try:
                    fixture.launch.assert_called_once()
                    environment, descriptors = fixture.launch.call_args.args
                    self.assertTrue(Path(environment['LD_PRELOAD']).is_file())
                    prefix = 'SIGRUND_DURABLE_' if durable else 'SIGRUND_EXEC_'
                    self.assertEqual(environment[prefix + ('POINT' if durable else 'MODE')], mode)
                    self.assertEqual(len(descriptors), 2)
                finally:
                    gate.close()


if __name__ == '__main__':
    unittest.main()
