"""Deterministic SQLite WAL reference only; not a PeerPact runtime test.
A writer commit is placed exactly between two reads using synchronous calls.
"""
import pathlib,sqlite3,tempfile,unittest
class SnapshotReference(unittest.TestCase):
    def test_independent_reads_can_mix_versions(self):
        self.run_fixture(False,True)
    def test_one_read_transaction_retains_version(self):
        self.run_fixture(True,False)
    def run_fixture(self,transaction,expect_missing):
        with tempfile.TemporaryDirectory(prefix="snapshot-reference-") as d:
            p=pathlib.Path(d)/"ref.db"
            w=sqlite3.connect(p,isolation_level=None);r=sqlite3.connect(p,isolation_level=None)
            try:
                w.execute("pragma journal_mode=wal")
                w.executescript("create table channels(id primary key);create table messages(id primary key,channel_id);insert into channels values('before');insert into messages values('m0','before');")
                if transaction:r.execute("begin")
                channels={x[0] for x in r.execute("select id from channels")}
                self.assertEqual(channels,{"before"})
                # Barrier point: first query consumed, writer commits a new linked pair, next read follows.
                w.executescript("begin immediate;insert into channels values('after');insert into messages values('m1','after');commit;")
                messages=list(r.execute("select channel_id from messages"))
                self.assertEqual(any(x[0] not in channels for x in messages),expect_missing)
                if transaction:
                    self.assertEqual(messages,[("before",)])
                    r.execute("commit")
                self.assertEqual(set(r.execute("select id from channels")),{("before",),("after",)})
            finally:r.close();w.close()
if __name__=="__main__":unittest.main()
