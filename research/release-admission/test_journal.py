import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import journal

J, T = "synthetic-journal", "synthetic-target"
D0, D1 = "1" * 64, "2" * 64

class JournalTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.path.chmod(0o700)
        self.head = journal.bootstrap(self.path, J, T, D0)

    def append(self, head=None):
        return journal.append(self.path, J, T, self.head if head is None else head,
                              "intent", 1, 1, D1)

    def inspect(self, head=None):
        return journal.inspect(self.path, J, T, self.head if head is None else head)

    def record(self, seq):
        return self.path / journal.filename(seq)

    def test_exact_head_reopens(self):
        new = self.append()
        records = self.inspect(new)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["previous"], self.head)
        self.assertEqual(records[1]["state_sha256"], D1)
        self.assertEqual(records[1]["event"], "intent")
        self.assertEqual(journal.digest(self.record(1).read_bytes()), new)

    def test_stale_anchor_refuses_read_and_append(self):
        new = self.append()
        with self.assertRaises(journal.Hold):
            self.inspect()
        with self.assertRaises(journal.Hold):
            self.append()
        self.assertEqual(len(self.inspect(new)), 2)

    def test_wrong_identity(self):
        for j, t in [("other", T), (J, "other")]:
            with self.assertRaises(journal.Hold):
                journal.inspect(self.path, j, t, self.head)

    def test_anchor_mandatory(self):
        for value in ("", None, 123, "g"*64):
            with self.assertRaises(journal.Hold):
                journal.inspect(self.path, J, T, value)

    def test_bootstrap_not_repeated(self):
        with self.assertRaises(journal.Hold):
            journal.bootstrap(self.path, J, T, D0)
        self.assertEqual(len(self.inspect()), 1)

    def test_corrupt_content_is_rejected(self):
        raw = self.record(0).read_bytes()
        self.record(0).write_bytes(raw.replace(D0.encode(), D1.encode()))
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_duplicate_key_even_with_matching_digest(self):
        raw = self.record(0).read_bytes()
        bad = raw.replace(b'{"event":', b'{"schema":1,"event":', 1)
        self.record(0).write_bytes(bad)
        with self.assertRaises(journal.Hold):
            self.inspect(journal.digest(bad))

    def test_noncanonical_record_rejected(self):
        obj = json.loads(self.record(0).read_bytes())
        raw = json.dumps(obj, indent=2).encode()
        self.record(0).write_bytes(raw)
        with self.assertRaises(journal.Hold):
            self.inspect(journal.digest(raw))

    def test_truncated_record(self):
        self.record(0).write_bytes(b'{"schema":')
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_oversized_record(self):
        self.record(0).write_bytes(b" "*4097)
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_symlink_record(self):
        with tempfile.TemporaryDirectory() as sibling:
            original = Path(sibling) / "original"
            self.record(0).rename(original)
            self.record(0).symlink_to(original)
            with self.assertRaises((journal.Hold, OSError)):
                self.inspect()

    def test_symlink_lock(self):
        lock = self.path / "lock"
        with tempfile.TemporaryDirectory() as sibling:
            other = Path(sibling) / "lock"
            lock.rename(other)
            lock.symlink_to(other)
            with self.assertRaises((journal.Hold, OSError)):
                self.inspect()

    def test_fifo_record_rejected_without_blocking(self):
        self.record(0).unlink()
        os.mkfifo(self.record(0),0o600)
        with self.assertRaises((journal.Hold,OSError)):
            self.inspect()

    def test_root_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as sibling:
            alias = Path(sibling) / "alias"
            alias.symlink_to(self.path, target_is_directory=True)
            with self.assertRaises((journal.Hold,OSError)):
                journal.inspect(alias,J,T,self.head)

    def test_file_hardlink_rejected(self):
        new = self.append()
        with tempfile.TemporaryDirectory() as sibling:
            os.link(self.record(1), Path(sibling) / "other")
            with self.assertRaises(journal.Hold):
                self.inspect(new)

    def test_wrong_file_mode(self):
        self.record(0).chmod(0o644)
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_wrong_directory_mode(self):
        self.path.chmod(0o755)
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_gap(self):
        new = self.append()
        self.record(1).rename(self.record(2))
        with self.assertRaises(journal.Hold):
            self.inspect(new)

    def test_unexpected_entry(self):
        (self.path / "unexpected").write_text("x")
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_wrong_event_does_not_write(self):
        with self.assertRaises(journal.Hold):
            journal.append(self.path,J,T,self.head,"genesis",1,1,D1)
        self.assertEqual(len(self.inspect()),1)

    def test_bad_digest_does_not_write(self):
        with self.assertRaises(journal.Hold):
            journal.append(self.path,J,T,self.head,"intent",1,1,"invalid")
        self.assertEqual(len(self.inspect()),1)

    def test_bounded_journal_has_no_eviction(self):
        with patch.object(journal, "MAX_RECORDS", 2):
            new = self.append()
            with self.assertRaises(journal.Hold):
                self.append(new)
            self.assertEqual(len(self.inspect(new)),2)

    def test_single_writer_exclusion(self):
        with journal.locked_directory(self.path):
            with self.assertRaises(journal.Hold):
                self.append()
        self.assertEqual(len(self.inspect()),1)

    def test_inspection_is_read_only(self):
        before = {p.name:p.read_bytes() for p in self.path.iterdir()}
        self.inspect()
        after = {p.name:p.read_bytes() for p in self.path.iterdir()}
        self.assertEqual(before, after)

    def crash(self, checkpoint):
        command = """import os,sys,journal
def kill(at):
    if at == sys.argv[3]:
        os._exit(73)
journal.append(sys.argv[1], 'synthetic-journal', 'synthetic-target', sys.argv[2], 'intent', 1, 1, '2'*64, _checkpoint=kill)
"""
        r = subprocess.run([sys.executable,"-c",command,str(self.path),self.head,checkpoint],
                           cwd=Path(__file__).resolve().parent,timeout=10,capture_output=True)
        self.assertEqual(r.returncode,73,r.stderr)
        with self.assertRaises((journal.Hold,OSError)):
            self.inspect()
        with self.assertRaises((journal.Hold,OSError)):
            self.append()

    def test_process_death_after_temp_create(self):
        self.crash("after_temp_create")

    def test_process_death_after_write(self):
        self.crash("after_write")

    def test_process_death_after_file_fsync(self):
        self.crash("after_file_fsync")

    def test_process_death_after_link(self):
        self.crash("after_link")

    def test_process_death_after_unlink(self):
        self.crash("after_unlink")

    def test_process_death_after_dir_fsync(self):
        self.crash("after_directory_fsync")

    def test_competing_final_name_never_overwritten(self):
        old = self.record(0).read_bytes()
        final = self.record(1)
        sentinel = b"synthetic competing writer"
        def inject(at):
            if at == "after_file_fsync":
                with final.open("xb") as f:
                    f.write(sentinel)
        with self.assertRaises(FileExistsError):
            journal.append(self.path,J,T,self.head,"intent",1,1,D1,_checkpoint=inject)
        self.assertEqual(self.record(0).read_bytes(), old)
        self.assertEqual(final.read_bytes(), sentinel)
        with self.assertRaises(journal.Hold):
            self.inspect()
        self.assertEqual(final.read_bytes(), sentinel)

    def test_simultaneous_writers_only_one_receipt(self):
        import threading
        barrier = threading.Barrier(2)
        results = []
        def writer(intent):
            try:
                barrier.wait(timeout=5)
                results.append(journal.append(self.path,J,T,self.head,"intent",1,intent,D1))
            except Exception as e:
                results.append(e)
        workers = [threading.Thread(target=writer,args=(i,),daemon=True) for i in (1,2)]
        for t in workers: t.start()
        for t in workers: t.join(timeout=10)
        self.assertTrue(all(not t.is_alive() for t in workers))
        self.assertEqual(len(results),2)
        wins = [v for v in results if type(v) is str]
        losses = [v for v in results if isinstance(v,journal.Hold)]
        self.assertEqual(len(wins),1,results)
        self.assertEqual(len(losses),1,results)
        self.assertIn(str(losses[0]),("journal busy","external anchor mismatch"))
        self.assertEqual(len(self.inspect(wins[0])),2)
        self.assertFalse(self.record(2).exists())
        with self.assertRaises(journal.Hold):
            self.inspect()

    def test_tail_deletion_with_newer_external_anchor(self):
        newer=self.append()
        self.record(1).unlink()
        before={p.name:p.read_bytes() for p in self.path.iterdir()}
        with self.assertRaises(journal.Hold):
            self.inspect(newer)
        with self.assertRaises(journal.Hold):
            self.append(newer)
        self.assertEqual({p.name:p.read_bytes() for p in self.path.iterdir()},before)
        self.assertFalse(self.record(1).exists())

    def test_death_before_temp_creation_no_mutation(self):
        before={p.name:p.read_bytes() for p in self.path.iterdir()}
        command = """import os,sys,journal
def kill(*args, **kwargs):
    os._exit(73)
journal.publish_record=kill
journal.append(sys.argv[1], 'synthetic-journal', 'synthetic-target', sys.argv[2], 'intent', 1, 1, '2'*64)
"""
        r=subprocess.run([sys.executable,"-c",command,str(self.path),self.head],
                         cwd=Path(__file__).resolve().parent,timeout=10,capture_output=True)
        self.assertEqual(r.returncode,73,r.stderr)
        self.assertEqual({p.name:p.read_bytes() for p in self.path.iterdir()},before)
        self.assertEqual(len(self.inspect()),1)

    def test_stale_anchor_denial_does_not_change_snapshot(self):
        newer=self.append()
        before={p.name:p.read_bytes() for p in self.path.iterdir()}
        with self.assertRaises(journal.Hold):
            self.inspect()
        with self.assertRaises(journal.Hold):
            self.append()
        self.assertEqual({p.name:p.read_bytes() for p in self.path.iterdir()},before)
        self.assertEqual(len(self.inspect(newer)),2)


if __name__ == "__main__":
    unittest.main()
