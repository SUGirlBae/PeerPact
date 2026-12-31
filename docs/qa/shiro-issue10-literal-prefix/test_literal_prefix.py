"""Synthetic-only prefix projection checks; in-memory tables, no real replicas."""
import sqlite3, unittest
from contextlib import closing
from state_fingerprint import LOCAL_DEVICE_PROJECTION
class Prefix(unittest.TestCase):
    def projection(self,k):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("create table local_device(k text collate nocase, v text)")
            db.execute("insert into local_device values(?,?)",(k,"synthetic"))
            return db.execute(LOCAL_DEVICE_PROJECTION).fetchone()
    def test_authority_literal(self):
        self.assertEqual(self.projection("project_membership_authority.v1.synthetic"),("project_membership_authority.v1.synthetic","synthetic"))
    def test_seq_literal(self):
        self.assertEqual(self.projection("seq.synthetic"),("seq.synthetic","synthetic"))
    def test_prefix_only(self):
        self.assertEqual(self.projection("projectXmembershipXauthority.v1.synthetic"),("projectXmembershipXauthority.v1.synthetic",None))
    def test_case_sensitive(self):
        self.assertEqual(self.projection("SEQ.synthetic"),("SEQ.synthetic",None))
if __name__=="__main__":unittest.main()
