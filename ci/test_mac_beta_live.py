import unittest
from types import SimpleNamespace
import os
import io
import json
import contextlib
from unittest.mock import patch
import urllib.error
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
    def test_exact_standard_agent_credential_shape(self):
        d={"ok":True,"credential":"aaw_agt_"+"1"*12+"_"+"2"*48,
           "credentialRecord":{"credentialMode":"STANDARD","agentId":b.AGENT,"ownerId":b.OWNER,
                               "status":"ACTIVE","expiresAt":b.now()+9_000_000}}
        self.assertEqual(b.agent_record(d)["agent"],b.HANDLE)
        for bad in ("aaw_ops_"+"1"*12+"_"+"2"*48,"aaw_agt_1_2"):
            with self.assertRaises(ValueError): b.agent_record(dict(d,credential=bad))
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

class ClosedDiagnostics(unittest.TestCase):
    def setUp(self):
        self.sha_patch=patch.dict(os.environ,{"GITHUB_SHA":"12345678"+"9"*32})
        self.sha_patch.start()
        self.addCleanup(self.sha_patch.stop)

    def test_allowlisted_error_only(self):
        self.assertEqual(b.closed_error({"error":{"code":"ROLE_DENIED","message":"secret"}}),"ENVELOPE_CODE_ROLE_DENIED")
        for value in ("SECRET_VALUE","aaw_cc_private",123,[],None):
            self.assertEqual(b.closed_error({"error":{"code":value}}),"ENVELOPE_CODE_UNLISTED")
    def test_http_error_is_closed_and_never_replayed(self):
        body=json.dumps({"error":{"code":"ROLE_DENIED","message":"PRIVATE_SENTINEL"}}).encode()
        error=urllib.error.HTTPError(b.ORIGIN,403,"PRIVATE_SENTINEL",{},io.BytesIO(body))
        out=io.StringIO()
        with patch("urllib.request.build_opener") as factory, contextlib.redirect_stdout(out):
            factory.return_value.open.side_effect=error
            with self.assertRaises(ValueError):
                b.post("/api/v2/hw/identity.connect_code.issue",{},"PRIVATE_SENTINEL")
            self.assertEqual(factory.return_value.open.call_count,1)
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_HTTP_MINT_DISPATCH_ATTEMPT","BETA_HTTP_MINT_RESPONSE_403","BETA_HTTP_MINT_CONTENT_other","BETA_HTTP_MINT_ENVELOPE_CODE_ROLE_DENIED"])
    def test_exact_enrollment_denial_codes(self):
        for code in sorted(b.HUB_ERRORS):
            body=json.dumps({"error":{"code":code,"message":"PRIVATE_SENTINEL"}}).encode()
            error=urllib.error.HTTPError(b.ORIGIN,403,"PRIVATE_SENTINEL",{},io.BytesIO(body))
            out=io.StringIO()
            with patch("urllib.request.build_opener") as factory, contextlib.redirect_stdout(out):
                factory.return_value.open.side_effect=error
                with self.assertRaises(ValueError):
                    b.post("/api/v2/hw/identity.node.enroll",{})
                self.assertEqual(factory.return_value.open.call_count,1)
            self.assertEqual(out.getvalue().splitlines(),[
                "BETA_HTTP_ENROLL_DISPATCH_ATTEMPT","BETA_HTTP_ENROLL_RESPONSE_403","BETA_HTTP_ENROLL_CONTENT_other","BETA_HTTP_ENROLL_ENVELOPE_CODE_"+code])
    def test_uncertain_delivery_and_no_retry(self):
        out=io.StringIO()
        with patch("urllib.request.build_opener") as factory, contextlib.redirect_stdout(out):
            factory.return_value.open.side_effect=urllib.error.URLError("PRIVATE_SENTINEL")
            with self.assertRaises(ValueError):
                b.post("/api/v2/hw/identity.node.enroll",{})
            self.assertEqual(factory.return_value.open.call_count,1)
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_HTTP_ENROLL_DISPATCH_ATTEMPT","BETA_HTTP_ENROLL_DELIVERY_UNKNOWN"])

    def test_html_403_is_not_hub_envelope(self):
        error=urllib.error.HTTPError(b.ORIGIN,403,"PRIVATE",{"Content-Type":"text/html; charset=utf-8"},io.BytesIO(b"<html>PRIVATE</html>"))
        out=io.StringIO()
        with patch("urllib.request.build_opener") as factory, contextlib.redirect_stdout(out):
            factory.return_value.open.side_effect=error
            with self.assertRaises(ValueError):
                b.post("/api/v2/hw/identity.connect_code.issue",{},"PRIVATE")
            self.assertEqual(factory.return_value.open.call_count,1)
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_HTTP_MINT_DISPATCH_ATTEMPT","BETA_HTTP_MINT_RESPONSE_403",
            "BETA_HTTP_MINT_CONTENT_html","BETA_HTTP_MINT_NOT_JSON"])
    def test_preflight_has_no_credentials_and_denies_edge_403(self):
        error=urllib.error.HTTPError(b.ORIGIN,403,"PRIVATE",{"Content-Type":"text/html"},io.BytesIO(b"PRIVATE"))
        out=io.StringIO()
        with patch("urllib.request.build_opener") as factory, contextlib.redirect_stdout(out):
            opener=factory.return_value
            opener.open.side_effect=error
            with self.assertRaises(ValueError): b.preflight()
            self.assertEqual(opener.open.call_count,1)
            req=opener.open.call_args.args[0]
            self.assertEqual(req.full_url,b.ORIGIN+"/api/v2/hub/build")
            self.assertEqual(req.get_method(),"GET")
            self.assertIsNone(req.data)
            self.assertEqual(dict(req.header_items()),{"User-agent":"aegis-node-mac-beta/12345678"})
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_HTTP_PREFLIGHT_DISPATCH_ATTEMPT","BETA_HTTP_PREFLIGHT_RESPONSE_403","BETA_HTTP_PREFLIGHT_CONTENT_html"])
    def test_content_type_is_closed(self):
        for value,family in (("application/json; charset=utf-8","json"),("application/problem+json","json"),
                             ("text/html","html"),("text/plain","text"),("PRIVATE","other")):
            self.assertEqual(b.content_family({"Content-Type":value}),family)

    def test_identifies_client_on_all_four_requests(self):
        cases=[(b.preflight, "/api/v2/hub/build", "GET"),
               (lambda: b.post("/api/v2/hw/identity.connect_code.issue",{},"fixture"),"/api/v2/hw/identity.connect_code.issue","POST"),
               (lambda: b.post("/api/v2/hw/identity.node.enroll",{}),"/api/v2/hw/identity.node.enroll","POST"),
               (lambda: b.post("/api/v2/g2/agents/connect/redeem",{}),"/api/v2/g2/agents/connect/redeem","POST")]
        for call,path,method in cases:
            with self.subTest(path=path), patch("urllib.request.build_opener") as factory, contextlib.redirect_stdout(io.StringIO()):
                factory.return_value.open.side_effect=urllib.error.HTTPError(b.ORIGIN,403,"fixture",{},io.BytesIO(b"{}"))
                with self.assertRaises(ValueError): call()
                self.assertEqual(factory.return_value.open.call_count,1)
                req=factory.return_value.open.call_args.args[0]
                self.assertEqual(req.full_url,b.ORIGIN+path)
                self.assertEqual(req.get_method(),method)
                self.assertEqual(req.get_header("User-agent"),"aegis-node-mac-beta/12345678")
                if path.endswith("issue"):
                    self.assertEqual(req.get_header("Authorization"),"Bearer fixture")
                else:
                    self.assertIsNone(req.get_header("Authorization"))
        with patch.dict(os.environ,{"GITHUB_SHA":"invalid"}):
            with self.assertRaises(ValueError): b.client_user_agent()

class NativeBatchDiagnostics(unittest.TestCase):
    def test_reports_closed_native_denial_not_secret(self):
        result=SimpleNamespace(returncode=4,stdout=b"PRIVATE_SENTINEL\nDENIED_OR_RECOVERY_REQUIRED\nBETA_TURN_1_EXIT_999\n")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(b.report_batch(result),[])
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_NATIVE_DENIED_OR_RECOVERY_REQUIRED","BETA_NATIVE_BATCH_EXIT_4",
            "BETA_NATIVE_NO_TURN_RESULT"])
    def test_native_diagnostics_are_closed(self):
        result=SimpleNamespace(returncode=4,stdout=b"BETA_DIAG_QUALIFY_BEGIN\nBETA_DIAG_SAFETY_AC_REQUIRED\nBETA_DIAG_NODE_STATUS_HTTP_200\nBETA_DIAG_TURN_1_BEGIN\nBETA_DIAG_PRIVATE_SENTINEL\n")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(b.report_batch(result),[])
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_DIAG_QUALIFY_BEGIN","BETA_DIAG_SAFETY_AC_REQUIRED","BETA_DIAG_NODE_STATUS_HTTP_200",
            "BETA_DIAG_TURN_1_BEGIN","BETA_NATIVE_BATCH_EXIT_4","BETA_NATIVE_NO_TURN_RESULT"])
    def test_observation_denials_are_closed_and_never_turn_receipts(self):
        labels = ("OBSERVATION_AUTHORITY_MISSING","OBSERVATION_POLICY_UNAVAILABLE",
                  "OBSERVATION_OWNER_PRIORITY_NOT_CLEAR","OBSERVATION_LOCAL_STOP_NOT_CLEAR",
                  "IDLE_CPU_FIRST_SAMPLE_UNAVAILABLE","IDLE_CPU_SECOND_SAMPLE_UNAVAILABLE",
                  "IDLE_CPU_PROJECTION_DENIED","OBSERVATION_FINAL_TIMESTAMP_RANGE")
        valid = ["BETA_DIAG_"+label for label in labels]
        invalid = ["BETA_DIAG_OBSERVATION_PRIVATE_SENTINEL","BETA_DIAG_IDLE_CPU_42",
                   "BETA_DIAG_OBSERVATION_POLICY_UNAVAILABLE secret"]
        for token in valid:
            self.assertTrue(b.closed_native_diag(token))
        for token in invalid:
            self.assertFalse(b.closed_native_diag(token))
        result = SimpleNamespace(returncode=4,stdout=("\n".join(valid+invalid)+"\n").encode("ascii"))
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(b.report_batch(result),[])
        self.assertEqual(out.getvalue().splitlines(),valid+[
            "BETA_NATIVE_BATCH_EXIT_4","BETA_NATIVE_NO_TURN_RESULT"])
    def test_native_qualification_denials_are_closed(self):
        valid = ["BETA_DIAG_QUALIFY_"+token for token in (
            "INITIAL_AUTHORITY_OR_STATUS","LEDGER_OPEN","SCOPE","DIAGNOSTIC_APPROVAL",
            "OBSERVATION_WIRE","OBSERVATION_SAFETY","OBSERVATION_PROJECTION",
            "OBSERVATION_INSUFFICIENT","OBSERVATION_EXPIRED_BEFORE_RESERVATION","RESERVATION","WORKER_UNAVAILABLE","WORKER_UNCERTAIN","RECEIPT")]
        invalid = ["BETA_DIAG_QUALIFY_PRIVATE_SENTINEL","BETA_DIAG_QUALIFY_OBSERVATION_INSUFFICIENT 123"]
        result = SimpleNamespace(returncode=4,stdout=("\n".join(valid+invalid)+"\n").encode("ascii"))
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(b.report_batch(result),[])
        self.assertEqual(out.getvalue().splitlines(),valid+[
            "BETA_NATIVE_BATCH_EXIT_4","BETA_NATIVE_NO_TURN_RESULT"])
    def test_preserves_exact_turn_receipts(self):
        result=SimpleNamespace(returncode=11,stdout=b"BETA_TURN_1_EXIT_0\nBETA_TURN_2_EXIT_11\n")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(b.report_batch(result),["BETA_TURN_1_EXIT_0","BETA_TURN_2_EXIT_11"])
        self.assertEqual(out.getvalue().splitlines(),[
            "BETA_TURN_1_EXIT_0","BETA_TURN_2_EXIT_11","BETA_NATIVE_BATCH_EXIT_11"])

class ReceiptDiagnostics(unittest.TestCase):
    def receipt(self):
        node="nod_"+"1"*16
        pub=base64.b64encode(b"x"*32).decode()
        fp=hashlib.sha256(b"x"*32).hexdigest()
        cid="nodcred_"+"2"*16
        prefix="aaw_nod_"+"3"*12
        common={"owner_id":b.OWNER,"agent_id":b.AGENT,"node_id":node,
                "key_generation":1,"public_key_b64":pub,"public_fingerprint":"sha256:"+fp,
                "revoked_at":None,"credential_id":cid}
        d={"bound_tenant":b.OWNER,"node":dict(common,platform="macos",status="active",
                rotated_at=None,created_at=100,updated_at=100),
           "credential_record":dict(common,status="ACTIVE",issued_at=100,expires_at=200,key_prefix=prefix),
           "credential":prefix+"_"+"4"*48}
        return d,node,{"public_key_fingerprint":fp},pub
    def test_bounded_server_clock_skew(self):
        local=100_000
        for delta,allowed in ((-1000,True),(200,True),(4900,True),(5000,True),(5100,False)):
            d,node,proof,pub=self.receipt()
            issued=local+delta
            d["node"].update(created_at=issued,updated_at=issued)
            d["credential_record"].update(issued_at=issued,expires_at=local+60_000)
            if allowed:
                self.assertEqual(b.node_record(d,node,proof,pub,local)["node_id"],node)
                d["credential_record"]["expires_at"]=issued
                with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(ValueError):
                    b.node_record(d,node,proof,pub,local)
            else:
                out=io.StringIO()
                with contextlib.redirect_stdout(out),self.assertRaises(ValueError):
                    b.node_record(d,node,proof,pub,local)
                self.assertEqual(out.getvalue().splitlines(),["BETA_NODE_RECEIPT_DENIED_ISSUED_AFTER_LOCAL_CLOCK_SKEW"])
    def test_valid_receipt_and_closed_field_denials(self):
        d,node,proof,pub=self.receipt()
        self.assertEqual(b.node_record(d,node,proof,pub,101)["node_id"],node)
        cases=[("node","owner_id","PRIVATE_SENTINEL","NODE_OWNER_ID"),
               ("node","created_at",99,"NODE_CREATED_AT"),
               ("credential_record","expires_at",101,"CREDENTIAL_RECORD_EXPIRES_AT"),
               ("credential_record","public_fingerprint","PRIVATE_SENTINEL","CREDENTIAL_RECORD_PUBLIC_FINGERPRINT"),
               ("credential_record","key_prefix","PRIVATE_SENTINEL","CREDENTIAL_RECORD_KEY_PREFIX")]
        for obj,key,value,label in cases:
            broken=copy.deepcopy(d)
            broken[obj][key]=value
            out=io.StringIO()
            with contextlib.redirect_stdout(out),self.assertRaises(ValueError):
                b.node_record(broken,node,proof,pub,101)
            self.assertEqual(out.getvalue().splitlines(),["BETA_NODE_RECEIPT_DENIED_"+label])
        for at,label in ((200,"CREDENTIAL_RECORD_EXPIRES_AT"),):
            out=io.StringIO()
            with contextlib.redirect_stdout(out),self.assertRaises(ValueError):
                b.node_record(d,node,proof,pub,at)
            self.assertEqual(out.getvalue().splitlines(),["BETA_NODE_RECEIPT_DENIED_"+label])
        broken=copy.deepcopy(d); del broken["node"]["revoked_at"]
        out=io.StringIO()
        with contextlib.redirect_stdout(out),self.assertRaises(ValueError):
            b.node_record(broken,node,proof,pub,101)
        self.assertEqual(out.getvalue().splitlines(),["BETA_NODE_RECEIPT_DENIED_NODE_REVOKED_AT"])

if __name__=="__main__": unittest.main()
