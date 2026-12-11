import unittest
import copy
import hashlib
import base64
import mac_beta_live as b

class Gates(unittest.TestCase):
    def fixture(self):
        return {"issues":["i-unit-beta-mac-cpu%d-20261211"%i for i in range(1,6)],
                "approval_ref":"MAIL-1234ABCD","owner_policy_generation":1,
                "memory_bytes":1048576,"min_free_bytes":2097152,"require_ac":True,
                "min_battery_percent":50,"allow_low_power":False}
    def test_five_distinct_owner_choices_required(self):
        f=self.fixture()
        self.assertEqual(b.fixture(f),f)
        for bad in (f["issues"][:2], f["issues"][:4]+[f["issues"][0]],
                    f["issues"][:4]+["other-issue"]):
            with self.assertRaises(ValueError): b.fixture(dict(f,issues=bad))
        for k in ("approval_ref","memory_bytes","require_ac"):
            x=copy.deepcopy(f);del x[k]
            with self.assertRaises(ValueError): b.fixture(x)
        with self.assertRaises(ValueError): b.fixture(dict(f,require_ac=1))
    def test_policy_preserves_exact_approved_budget_and_expiry(self):
        r={"origin":b.ORIGIN,"owner_id":b.OWNER,"agent_id":b.AGENT,
           "node_id":"nod_1111111111111111","key_generation":1,
           "public_key_fingerprint":[1]*32,"expires_at_ms":200000}
        p=b.policy(self.fixture(),r,"aegis.beta.fixture",100)
        self.assertEqual(p["consent"]["daily_cpu_us"],14000000)
        self.assertEqual(p["scope"]["per_turn_cpu_us"],2000000)
        self.assertEqual(p["scope"]["day_end_ms"],86400100)
        self.assertEqual(p["consent"]["expires_at_ms"],200000)
        self.assertEqual(p["diagnostics"][0]["diagnostic_cpu_us"],4000000)
        self.assertEqual(p["grants"],[])
        with self.assertRaises(ValueError): b.policy(self.fixture(),dict(r,expires_at_ms=101), "aegis.beta.fixture",100)

if __name__=="__main__": unittest.main()
