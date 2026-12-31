"""Purely synthetic observation-format tests, no product execution."""
import unittest
from rejection_report import verify_observation
def fixture():
    return {"returncode":1,"result":{"code":"example_rejection"},"semantic_diff":[],"side_effects":[]}
class Test(unittest.TestCase):
    def test_all_required_fields(self):
        self.assertTrue(verify_observation("example_rejection",fixture())["fields_valid"])
    def test_incomplete_or_invalid(self):
        for key,value in [
            ("returncode",0),("returncode",-9),("returncode",True),
            ("result","example_rejection"),("result",{"code":"generic_io"}),
            ("result",{"code":"example_rejection_extra"}),
            ("semantic_diff",None),("semantic_diff",["changed"]),
            ("side_effects",None),("side_effects",["new_file"])]:
            with self.subTest(key=key,value=value):
                obs=fixture();obs[key]=value
                self.assertFalse(verify_observation("example_rejection",obs)["fields_valid"])
    def test_missing_and_invalid(self):
        for key in fixture():
            with self.subTest(key=key):
                obs=fixture();del obs[key]
                self.assertFalse(verify_observation("example_rejection",obs)["fields_valid"])
        self.assertFalse(verify_observation("example_rejection",None)["fields_valid"])
        self.assertFalse(verify_observation("",fixture())["fields_valid"])
if __name__=="__main__":unittest.main()
