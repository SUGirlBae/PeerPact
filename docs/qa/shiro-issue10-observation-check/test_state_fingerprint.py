import sqlite3,tempfile,pathlib,unittest
from contextlib import closing
from unittest.mock import patch
from state_fingerprint import fingerprint,changed,open_readonly
class Test(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.p=pathlib.Path(self.tmp.name)/"test.db"
        with sqlite3.connect(self.p) as c:
            c.executescript("create table t(x,y);create table local_device(k primary key,v);insert into t values(1,'a'),(1,'a'),(2,x'0102');insert into local_device values('secret-synthetic-placeholder','x'),('seq.p.c','1');")
    def tearDown(self):self.tmp.cleanup()
    def mutate(self,sql):
        with sqlite3.connect(self.p) as c:c.executescript(sql)
    def test_repeat(self):self.assertEqual(fingerprint(self.p),fingerprint(self.p))
    def test_row_order(self):
        a=fingerprint(self.p);self.mutate("delete from t;insert into t values(2,x'0102'),(1,'a'),(1,'a');");self.assertEqual(a,fingerprint(self.p))
    def test_duplicate(self):
        a=fingerprint(self.p);self.mutate("delete from t where rowid=(select min(rowid) from t)");self.assertEqual(changed(a,fingerprint(self.p)),["table:t"])
    def test_value_types(self):
        a=fingerprint(self.p);self.mutate("update t set x='1' where x=1");self.assertIn("table:t",changed(a,fingerprint(self.p)))
    def test_seq(self):
        a=fingerprint(self.p);self.mutate("update local_device set v='2' where k='seq.p.c'");self.assertEqual(changed(a,fingerprint(self.p)),["table:local_device"])
    def test_unread_secret_value(self):
        a=fingerprint(self.p);self.mutate("update local_device set v='do-not-read' where k='secret-synthetic-placeholder'");self.assertEqual(a,fingerprint(self.p))
    def test_rollback(self):
        a=fingerprint(self.p)
        with sqlite3.connect(self.p) as c:c.execute("begin");c.execute("update t set x=9");c.rollback()
        self.assertEqual(a,fingerprint(self.p))
    def test_readonly_settings(self):
        with closing(open_readonly(self.p)) as db:
            self.assertEqual(db.execute("pragma query_only").fetchone(),(1,))
            self.assertEqual(db.execute("pragma trusted_schema").fetchone(),(0,))
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("insert into t values(9,9)")
    def test_mode_ro_is_independent(self):
        with closing(open_readonly(self.p)) as db:
            db.execute("pragma query_only=OFF")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("insert into t values(9,9)")
    def test_connection_closed(self):
        db=open_readonly(self.p)
        with patch("state_fingerprint.open_readonly",return_value=db):
            fingerprint(self.p)
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("select 1")
    def test_schema(self):
        a=fingerprint(self.p);self.mutate("create table new(t)");self.assertIn("schema",changed(a,fingerprint(self.p)))
if __name__=="__main__":unittest.main()
