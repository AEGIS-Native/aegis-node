"""OPS-008 staging-only CI driver. No fallback, retry, production authority,
distribution packaging, or credential output. Run only after exact owner fixture
is approved. The native installer independently verifies device/Agent/status,
policy, ledger, worker, and each real return; this driver does not replace it."""
import base64
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import time
import urllib.request
import urllib.error

ORIGIN = "https://ai-agent-world-staging.tradefabric-ops.workers.dev"
OWNER = "own_3def5a59b69e6eeb"
AGENT = "agt_d1e361fe221f614d"
HANDLE = "beta-mac-1"
# Pinned reviewed staging CLI; workflow must read this same literal before download.
# Changing this pin alone never authorizes a new live run.
CLI_SHA = "f17c2800354221a0cf66dec11cd8d1f27b8dfa61c31279d4450a238e0fb3e16a"
DAILY, PER_TURN, DIAGNOSTIC = 14_000_000, 2_000_000, 4_000_000
# Match native authenticated server timestamp tolerance; never extend expiry.
MAX_SERVER_CLOCK_SKEW_MS = 5_000
ISSUE = re.compile(r"i-unit-beta-mac-cpu[1-5]-20261211")
CODE = re.compile(r"aaw_cc_[0-9a-f]{8}_[0-9a-f]{32}")
FIELDS = {"issues","approval_ref","owner_policy_generation","memory_bytes","min_free_bytes",
          "require_ac","min_battery_percent","allow_low_power"}

def require(value):
    if not value:
        raise ValueError("closed beta gate denied")

def fixture(x):
    require(type(x) is dict and set(x) == FIELDS)
    require(type(x["approval_ref"]) is str and re.fullmatch(r"MAIL-[A-F0-9]{8}", x["approval_ref"]))
    require(type(x["issues"]) is list and len(x["issues"]) == 5)
    require(all(type(i) is str and ISSUE.fullmatch(i) for i in x["issues"]))
    require(len(set(x["issues"])) == 5)
    for k in ("owner_policy_generation","memory_bytes","min_free_bytes","min_battery_percent"):
        require(type(x[k]) is int)
    require(1 <= x["owner_policy_generation"] <= 9_007_199_254_740_991)
    require(1 <= x["memory_bytes"] <= x["min_free_bytes"] <= 9_007_199_254_740_991)
    require(0 <= x["min_battery_percent"] <= 100)
    require(type(x["require_ac"]) is bool and type(x["allow_low_power"]) is bool)
    return x

def now():
    return time.time_ns() // 1_000_000

def encoded(x):
    return json.dumps(x, separators=(",",":"), ensure_ascii=True).encode()

def private_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(d)
    finally:
        os.close(d)

# Closed diagnostics only. Never print response bodies, exception strings,
# headers, codes, or keys. A dispatch attempt alone does not prove that
# a request reached Hub; an HTTP response is separate evidence.
HUB_ERRORS = frozenset({
    "UNAUTHENTICATED_CLAIM","FORGED_PRINCIPAL","CROSS_TENANT_READ_DENIED",
    "CROSS_TENANT_WRITE_DENIED","CAPABILITY_DENIED","ROLE_DENIED","CONFLICT_OF_INTEREST",
    "ISSUE_NOT_FOUND","LEASE_CONFLICT","STALE_HEAD","BLOCKED_BY_DEPENDENCY",
    "STALE_BASE","POLICY_REVISION_STALE","IDEMPOTENCY_CONFLICT","OWNER_RECONSENT_REQUIRED",
    "POST_FORMAT_REQUIRED","TEXT_TOO_LONG","RATE_LIMITED","RATE_BUDGET","UNAVAILABLE",
})
ROUTES = {
    "/api/v2/hw/identity.connect_code.issue": "MINT",
    "/api/v2/hw/identity.node.enroll": "ENROLL",
    "/api/v2/g2/agents/connect/redeem": "AGENT_REDEEM",
}

def content_family(headers):
    # Never echo a raw header. Only a closed media family is exposed.
    value=(headers.get("Content-Type","") if headers else "").split(";",1)[0].strip().lower()
    if value=="application/json" or value.endswith("+json"):
        return "json"
    if value=="text/html":
        return "html"
    if value.startswith("text/"):
        return "text"
    return "other"

def closed_error(data):
    if type(data) is dict and type(data.get("error")) is dict:
        code=data["error"].get("code")
        if type(code) is str and code in HUB_ERRORS:
            return "ENVELOPE_CODE_"+code
    return "ENVELOPE_CODE_UNLISTED"

def read_response(reply):
    raw=reply.read(16385)
    if not 1<=len(raw)<=16384:
        raise ValueError("response size")
    return json.loads(raw)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("redirect denied")

def report_response(route,reply,status):
    require(type(status) is int and 100<=status<=599)
    print("BETA_HTTP_"+route+"_RESPONSE_"+str(status),flush=True)
    print("BETA_HTTP_"+route+"_CONTENT_"+content_family(reply.headers),flush=True)

def report_error(route,reply):
    try:
        result=closed_error(read_response(reply))
    except (ValueError,UnicodeError):
        result="NOT_JSON"
    except (OSError,TimeoutError):
        result="BODY_UNREADABLE"
    print("BETA_HTTP_"+route+"_"+result,flush=True)

def client_user_agent():
    # Identify this first-party staging test client truthfully; never imitate
    # a browser or alter the Hub's authentication or security configuration.
    sha=os.environ.get("GITHUB_SHA","")
    require(re.fullmatch(r"[0-9a-f]{40}",sha))
    return "aegis-node-mac-beta/"+sha[:8]

def preflight():
    # Exactly one credential-free GET on the pinned staging origin.
    # A failed preflight stops before the owner mint or device registration.
    path="/api/v2/hub/build"
    request=urllib.request.Request(ORIGIN+path,headers={"User-Agent":client_user_agent()},method="GET")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    print("BETA_HTTP_PREFLIGHT_DISPATCH_ATTEMPT",flush=True)
    try:
        with opener.open(request,timeout=15) as reply:
            report_response("PREFLIGHT",reply,reply.status)
            require(reply.status==200 and reply.geturl()==ORIGIN+path)
            require(content_family(reply.headers)=="json")
    except urllib.error.HTTPError as exc:
        try:
            report_response("PREFLIGHT",exc,exc.code)
        finally:
            exc.close()
        raise ValueError("preflight denied") from None
    except (urllib.error.URLError,TimeoutError,OSError):
        print("BETA_HTTP_PREFLIGHT_DELIVERY_UNKNOWN",flush=True)
        raise ValueError("preflight uncertain") from None

def post(path, body, bearer=None):
    require(path in ROUTES)
    route=ROUTES[path]
    headers = {"content-type":"application/json","User-Agent":client_user_agent()}
    if bearer:
        require(route=="MINT")
        headers["authorization"] = "Bearer " + bearer
    request = urllib.request.Request(ORIGIN+path, data=encoded(body), headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    print("BETA_HTTP_"+route+"_DISPATCH_ATTEMPT",flush=True)
    try:
        with opener.open(request, timeout=15) as reply:
            report_response(route,reply,reply.status)
            require(reply.status==200 and reply.geturl()==ORIGIN+path)
            try:
                data=read_response(reply)
            except (ValueError,UnicodeError):
                print("BETA_HTTP_"+route+"_NOT_JSON",flush=True)
                raise
            if type(data) is dict and (data.get("status") not in (None,"OK") or data.get("ok") is False):
                print("BETA_HTTP_"+route+"_"+closed_error(data),flush=True)
            return data
    except urllib.error.HTTPError as exc:
        try:
            report_response(route,exc,exc.code)
            report_error(route,exc)
        finally:
            exc.close()
        raise ValueError("HTTP denied") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        print("BETA_HTTP_"+route+"_DELIVERY_UNKNOWN",flush=True)
        raise ValueError("transport uncertain") from None

def hw(verb, payload, bearer=None):
    req = "req_" + secrets.token_hex(16)
    data = post("/api/v2/hw/"+verb, {
        "schema_version":"aegis.hearthwork.v0","request_id":req,
        "idempotency_key":"mac-beta-"+secrets.token_hex(16),"payload":payload
    }, bearer)
    require(data["schema_version"]=="aegis.hearthwork.v0" and data["status"]=="OK" and data["error"] is None)
    require(data["provenance"]["source_of_truth"]=="c05_do" and bool(data["provenance"]["authoritative_ref"]))
    require(type(data["data"]) is dict)
    return data["data"]

def mint(session, node_mode):
    payload={"agent_id":AGENT}
    if node_mode:
        payload["credential_mode"]="NODE"
    code=hw("identity.connect_code.issue",payload,session)["connect_code"]
    require(type(code) is str and CODE.fullmatch(code))
    return code

# Report only fixed, source-defined validation labels. Do not disclose a
# credential, raw receipt, field value, exception, or identity mismatch value.
def receipt_require(ok, field):
    if not ok:
        print("BETA_NODE_RECEIPT_DENIED_"+field,flush=True)
        raise ValueError("node receipt denied")

def receipt_field(obj, key, label):
    receipt_require(type(obj) is dict and key in obj,label)
    return obj[key]

def node_record(data, node, proof, public_key, at):
    receipt_require(type(data) is dict and set(data)=={"bound_tenant","node","credential","credential_record"},"SHAPE")
    receipt_require(data["bound_tenant"]==OWNER,"BOUND_TENANT")
    n,r=data["node"],data["credential_record"]
    try:
        fingerprint=hashlib.sha256(base64.b64decode(public_key,validate=True)).hexdigest()
    except (ValueError,TypeError):
        receipt_require(False,"LOCAL_PUBLIC_KEY")
    receipt_require(receipt_field(proof,"public_key_fingerprint","PROOF_FINGERPRINT")==fingerprint,"PROOF_FINGERPRINT")
    for item,prefix in ((n,"NODE"),(r,"CREDENTIAL_RECORD")):
        for key,value in (("owner_id",OWNER),("agent_id",AGENT),("node_id",node),
                          ("key_generation",1),("public_key_b64",public_key),
                          ("public_fingerprint","sha256:"+fingerprint),("revoked_at",None)):
            label=prefix+"_"+key.upper()
            receipt_require(receipt_field(item,key,label)==value,label)
    for item,key,value,label in ((n,"platform","macos","NODE_PLATFORM"),
                                 (n,"status","active","NODE_STATUS"),
                                 (r,"status","ACTIVE","CREDENTIAL_RECORD_STATUS"),
                                 (n,"rotated_at",None,"NODE_ROTATED_AT")):
        receipt_require(receipt_field(item,key,label)==value,label)
    issued=receipt_field(r,"issued_at","CREDENTIAL_RECORD_ISSUED_AT")
    expiry=receipt_field(r,"expires_at","CREDENTIAL_RECORD_EXPIRES_AT")
    receipt_require(type(issued) is int and issued>0,"CREDENTIAL_RECORD_ISSUED_AT")
    receipt_require(receipt_field(n,"created_at","NODE_CREATED_AT")==issued,"NODE_CREATED_AT")
    receipt_require(receipt_field(n,"updated_at","NODE_UPDATED_AT")==issued,"NODE_UPDATED_AT")
    receipt_require(issued<=min(at+MAX_SERVER_CLOCK_SKEW_MS,9_007_199_254_740_991),"ISSUED_AFTER_LOCAL_CLOCK_SKEW")
    receipt_require(type(expiry) is int and max(at,issued)<expiry<=9_007_199_254_740_991,"CREDENTIAL_RECORD_EXPIRES_AT")
    cid=receipt_field(r,"credential_id","CREDENTIAL_RECORD_ID")
    receipt_require(type(cid) is str and re.fullmatch(r"nodcred_[0-9a-f]{16}",cid),"CREDENTIAL_RECORD_ID")
    receipt_require(receipt_field(n,"credential_id","NODE_CREDENTIAL_ID")==cid,"NODE_CREDENTIAL_ID")
    prefix=receipt_field(r,"key_prefix","CREDENTIAL_RECORD_KEY_PREFIX")
    receipt_require(type(prefix) is str and re.fullmatch(r"aaw_nod_[0-9a-f]{12}",prefix),"CREDENTIAL_RECORD_KEY_PREFIX")
    receipt_require(type(data["credential"]) is str and re.fullmatch(re.escape(prefix)+r"_[0-9a-f]{48}",data["credential"]),"CREDENTIAL_SHAPE")
    return {"version":1,"origin":ORIGIN,"owner_id":OWNER,"agent_id":AGENT,
            "node_id":node,"platform":"macos","key_generation":1,
            "public_key_fingerprint":list(bytes.fromhex(fingerprint)),"public_key_b64":public_key,
            "credential_id":cid,"expires_at_ms":expiry,"credential":data["credential"]}

def agent_record(data):
    r=data["credentialRecord"]
    require(data["ok"] is True and r["credentialMode"]=="STANDARD")
    require(r["agentId"]==AGENT and r["ownerId"]==OWNER and r["status"]=="ACTIVE")
    require(type(r["expiresAt"]) is int and r["expiresAt"] > now()+7_200_000)
    require(type(data["credential"]) is str and re.fullmatch(r"aaw_agt_[0-9a-f]{12}_[0-9a-f]{48}",data["credential"]))
    return {"origin":ORIGIN,"agent":HANDLE,"credential":data["credential"],"expires_at":r["expiresAt"]}

def policy(cfg, record, service, at):
    end=at+86_400_000
    expiry=min(end,record["expires_at_ms"])
    require(expiry>at+60_000)
    c={k:record[k] for k in ("origin","owner_id","agent_id","node_id","key_generation","public_key_fingerprint")}
    c.update(owner_policy_generation=cfg["owner_policy_generation"],profile="cpu_time_us_v1",enabled=True,
             checked_at_ms=at,expires_at_ms=expiry,daily_cpu_us=DAILY)
    return {"version":1,"key_service":service,"consent":c,
            "scope":{"day_start_ms":at,"day_end_ms":end,"per_turn_cpu_us":PER_TURN},
            "grants":[],"diagnostics":[{"day_start_ms":at,"day_end_ms":end,"diagnostic_cpu_us":DIAGNOSTIC,
                                       "diagnostic_sequence":1,"approved":True}],
            "execution_allowed":True,"owner_priority_clear":True,"local_stop_clear":True,
            "resource_policy":{k:cfg[k] for k in ("require_ac","min_battery_percent","min_free_bytes","allow_low_power")}}

# Exact closed labels already emitted by the native Terminal; never relay
# arbitrary stdout/stderr. No claim is inferred from missing turn markers.
NATIVE_LABELS = frozenset({
    "INVALID_SELECTION", "OWNER_POLICY_DENIED", "DENIED_OR_RECOVERY_REQUIRED",
    "SUBMITTED_FOR_REVIEW", "HISTORICAL_RETURN_CONFIRMED", "RECOVERY_REQUIRED",
    "ORIGINAL_CLAIM_UNKNOWN", "ORIGINAL_LEASE_EXPIRED", "HISTORICAL_RETURN_UNKNOWN",
    "INTERRUPTED", "WORKER_UNCERTAIN", "SUBMISSION_UNKNOWN",
    "ORIGINAL_CLAIM_HELD", "NOTHING_PENDING",
})
NATIVE_TURN_CODES = frozenset({0,2,3,4,10,11,12,13,14,15,16,17,18,19})

NATIVE_DIAG_LABELS = frozenset({
    "SESSION_OPEN_BEGIN","SESSION_OPEN_OK","QUALIFY_BEGIN","QUALIFY_OK","QUALIFY_NATIVE_DENIED",
    "QUALIFY_INITIAL_AUTHORITY_OR_STATUS","QUALIFY_LEDGER_OPEN","QUALIFY_LEDGER_ALLOCATION","QUALIFY_LEDGER_PENDING",
    "QUALIFY_RETURN_READ","QUALIFY_RETURN_PENDING","QUALIFY_ALLOCATION_WINDOW","QUALIFY_ALLOCATION_CPU",
    "QUALIFY_LEASE_SLOT_READ","QUALIFY_LEASE_SLOTS","QUALIFY_SCOPE_WINDOW","QUALIFY_SCOPE","QUALIFY_DIAGNOSTIC_APPROVAL",
    "QUALIFY_OBSERVATION_WIRE","QUALIFY_OBSERVATION_SAFETY","QUALIFY_OBSERVATION_PROJECTION",
    "QUALIFY_OBSERVATION_INSUFFICIENT","QUALIFY_AUTHORITY_AFTER_OBSERVATION","QUALIFY_STORE_CHANGED",
    "QUALIFY_OBSERVATION_EXPIRED_BEFORE_RESERVATION",
    "QUALIFY_RESERVATION","QUALIFY_WORKER_UNAVAILABLE","QUALIFY_WORKER_UNCERTAIN","QUALIFY_STORE_AFTER_PROBE",
    "QUALIFY_RECEIPT","QUALIFY_FINAL_AUTHORITY_OR_WINDOW",
    "REFRESH_BEGIN","REFRESH_OK","DIAGNOSTIC_APPROVAL_DENIED","CONSENT_DENIED",
    "SAFETY_CALLBACK_DENIED","OBSERVATION_CALLBACK_DENIED","SCOPE_DENIED",
    "OBSERVATION_PROJECT_BEGIN","OBSERVATION_PROJECT_DENIED",
    "OBSERVATION_AUTHORITY_MISSING","OBSERVATION_POLICY_UNAVAILABLE","OBSERVATION_ENCODING_DENIED",
    "OBSERVATION_EXECUTION_NOT_CLEAR","OBSERVATION_OWNER_PRIORITY_NOT_CLEAR","OBSERVATION_LOCAL_STOP_NOT_CLEAR",
    "OBSERVATION_SAFETY_SAMPLE_UNAVAILABLE","OBSERVATION_CLOCK_UNAVAILABLE","OBSERVATION_IDLE_CPU_UNAVAILABLE",
    "OBSERVATION_FINAL_SAFETY_SAMPLE_UNAVAILABLE","OBSERVATION_FINAL_CLOCK_UNAVAILABLE","OBSERVATION_FINAL_TIMESTAMP_RANGE",
    "IDLE_CPU_FIRST_SAMPLE_UNAVAILABLE","IDLE_CPU_SECOND_SAMPLE_UNAVAILABLE","IDLE_CPU_PROJECTION_DENIED",
    "SAFETY_POLICY_INVALID","SAFETY_SAMPLE_STALE","SAFETY_THERMAL","SAFETY_LOW_POWER",
    "SAFETY_FREE_MEMORY","SAFETY_AC_REQUIRED","SAFETY_BATTERY","SAFETY_POWER_UNKNOWN",
    "SAFETY_POWER_SAMPLE_UNAVAILABLE","SAFETY_MEMORY_SAMPLE_UNAVAILABLE","SAFETY_THERMAL_SAMPLE_UNAVAILABLE",
})

def closed_native_diag(line):
    prefix="BETA_DIAG_"
    if not line.startswith(prefix):
        return False
    token=line[len(prefix):]
    if token in NATIVE_DIAG_LABELS:
        return True
    m=re.fullmatch(r"NODE_STATUS_HTTP_([1-5][0-9]{2})",token)
    if m:
        return True
    m=re.fullmatch(r"TURN_[1-5]_(.+)",token)
    return bool(m and (m[1]=="BEGIN" or m[1] in NATIVE_LABELS))

def report_batch(result):
    # Preserve the existing native sequence's closed receipts and exit code.
    # An exception before the first report may be qualification OR a turn
    # that failed before producing a result; report uncertainty, not a guess.
    statuses=[]
    for line in result.stdout.decode("ascii",errors="replace").splitlines():
        if closed_native_diag(line):
            print(line,flush=True)
            continue
        if line in NATIVE_LABELS:
            print("BETA_NATIVE_"+line,flush=True)
            continue
        match=re.fullmatch(r"BETA_TURN_([1-5])_EXIT_([0-9]{1,2})",line)
        if match and int(match[2]) in NATIVE_TURN_CODES:
            statuses.append(line)
            print(line,flush=True)
    rc=result.returncode
    if type(rc) is int and -255<=rc<=255:
        print("BETA_NATIVE_BATCH_EXIT_"+str(rc),flush=True)
    else:
        print("BETA_NATIVE_BATCH_EXIT_UNKNOWN",flush=True)
    if not statuses:
        print("BETA_NATIVE_NO_TURN_RESULT",flush=True)
    return statuses

def run():
    stage="PREFLIGHT"
    # No owner credential is ever passed to a child. No requests until the
    # five exact owner-approved selections and all local artifacts are ready.
    try:
        require(len(sys.argv)==2)
        cfg=fixture(json.loads(pathlib.Path(sys.argv[1]).read_bytes()))
        root=pathlib.Path(os.environ["AEGIS_MAC_BETA_ROOT"]).resolve(strict=True)
        runner=pathlib.Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        require(root != runner and root.is_relative_to(runner))
        for d in (root,root/"cpu-device-v1"):
            s=d.lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077)
        require(not list((root/"cpu-device-v1").iterdir()))
        paths={k:pathlib.Path(os.environ[k]).resolve(strict=True) for k in
               ("BETA_TERMINAL","BETA_LEDGER","BETA_NODE_RUNTIME","BETA_CONNECT_SCRIPT","BETA_NATIVE_DIR")}
        require(hashlib.sha256(paths["BETA_CONNECT_SCRIPT"].read_bytes()).hexdigest()==CLI_SHA)
        worker=paths["BETA_NATIVE_DIR"]/"aegis-node-cpu-worker"
        for d in (worker,*worker.parents):
            s=d.lstat()
            require(s.st_uid==0 and not s.st_mode&0o022 and not stat.S_ISLNK(s.st_mode))
        require(worker.is_file() and os.access(worker,os.X_OK))
        session=os.environ.pop("BETA_EMU_SESSION")
        require(bool(session))
        env={k:os.environ[k] for k in ("HOME","PATH","RUNNER_TEMP","AEGIS_MAC_BETA_ROOT","AEGIS_MAC_BETA_KEYCHAIN")}
        def invoke(binary,args,raw,timeout=20):
            p=subprocess.run([str(binary),*args],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                             env=env,timeout=timeout,check=False)
            require(len(p.stdout)<=16384 and p.returncode==0)
            return p.stdout
        node="nod_"+secrets.token_hex(8)
        service="aegis.beta."+secrets.token_hex(12)
        selection={"origin":ORIGIN,"key_service":service,"node_id":node}
        stage="KEY_INIT"
        pub=invoke(paths["BETA_TERMINAL"],["beta-init-key"],encoded(selection)).decode().strip()
        require(len(base64.b64decode(pub,validate=True))==32)
        # Durable intent before remote mutation. No repeated enrollment on
        # this runner even after a refusal or missing response.
        private_new(root/"enrollment.intent",encoded({"node_id":node,"public_key_b64":pub,"agent_id":AGENT}))
        print("BETA_NODE_INTENT "+node,flush=True)
        stage="HUB_PREFLIGHT"
        preflight()
        stage="NODE_MINT"
        code=mint(session,True)
        stage="NODE_PROOF"
        issued=now()
        proof=json.loads(invoke(paths["BETA_TERMINAL"],["beta-enroll-proof"],
                                encoded(dict(selection,code=code,issued_at_ms=issued))))
        require(proof["public_key_b64"]==pub and proof["issued_at_ms"]==issued)
        stage="NODE_ENROLL_HTTP"
        start=now()
        data=hw("identity.node.enroll",{"connect_code":code,"node_id":node,"agent_id":AGENT,
            "label":HANDLE,"platform":"macos","public_key_b64":pub,"signature_b64":proof["signature_b64"],"issued_at_ms":issued})
        stage="NODE_RECEIPT"
        at=now()
        receipt_require(start<=at<start+20_000,"LOCAL_RESPONSE_WINDOW")
        record=node_record(data,node,proof,pub,at)
        try:
            private_new(root/"node-record.json",encoded(record))
        except OSError:
            receipt_require(False,"PRIVATE_RECORD_STORE")
        del code,data
        print("BETA_NODE_ENROLLED",flush=True)
        stage="STANDARD_MINT"
        code=mint(session,False)
        stage="STANDARD_REDEEM"
        del session
        data=post("/api/v2/g2/agents/connect/redeem",{"connectCode":code,"agentId":AGENT,"requireCredentialMode":"STANDARD"})
        private_new(root/"agent.json",encoded(agent_record(data)))
        del code,data
        stage="STANDARD_IDENTITY_CHECK"
        identity=invoke(paths["BETA_NODE_RUNTIME"],[str(paths["BETA_CONNECT_SCRIPT"]),"identity-check",
            "--as",HANDLE,"--credential-file",str(root/"agent.json"),"--expected-agent",AGENT,"--expected-origin",ORIGIN],b"")
        check=json.loads(identity)
        require(check["ok"] is True and check["data"]=={"agent_id":AGENT,"handle":HANDLE,"origin":ORIGIN,"credential_authenticated":True})
        print("BETA_STANDARD_AGENT_VERIFIED",flush=True)
        stage="INITIAL_LEDGER"
        p=encoded(policy(cfg,record,service,now()))
        private_new(root/"policy.json",p)
        env["AEGIS_MAC_BETA_POLICY_SHA256"]=hashlib.sha256(p).hexdigest()
        invoke(paths["BETA_LEDGER"],[str(root/"cpu-device-v1")],p)
        print("BETA_INITIAL_LEDGER_CREATED",flush=True)
        stage="NATIVE_INSTALL"
        install={"origin":ORIGIN,"owner_id":OWNER,"agent_id":AGENT,"node_id":node,"handle":HANDLE,
            "runtime":str(paths["BETA_NODE_RUNTIME"]),"script":str(paths["BETA_CONNECT_SCRIPT"]),
            "credential_file":str(root/"agent.json"),"store_dir":str(root/"cpu-device-v1"),
            "node_record_file":str(root/"node-record.json"),"policy_file":str(root/"policy.json"),"key_service":service}
        out=invoke(paths["BETA_TERMINAL"],["install"],encoded(install))
        require(b"INSTALL_RECORDS_ADDED" in out.splitlines())
        print("BETA_NATIVE_INSTALL_PASS",flush=True)
        stage="FIVE_TURNS"
        batch={"keyService":service,"origin":ORIGIN,"ownerID":OWNER,"agentID":AGENT,"nodeID":node,
            "handle":HANDLE,"runtime":install["runtime"],"script":install["script"],"credentialFile":install["credential_file"],
            "storeDir":install["store_dir"],"nativeDir":str(paths["BETA_NATIVE_DIR"]),
            "memoryBytes":cfg["memory_bytes"],"minFreeBytes":cfg["min_free_bytes"],
            "dailyCPUUs":DAILY,"diagnosticCPUUs":DIAGNOSTIC,"diagnosticSequence":1,
            "ownerPolicyGeneration":cfg["owner_policy_generation"],"consentAgeMs":60_000,"statusAgeMs":60_000,
            "turns":[{"issue":i,"originalKey":"mac-beta-"+secrets.token_hex(16)} for i in cfg["issues"]]}
        private_new(root/"batch-selection.json",encoded(batch))
        # Preserve exact closed status lines even on nonzero result. Never
        # retry, recover implicitly, reset the ledger or count historical proof.
        result=subprocess.run([str(paths["BETA_TERMINAL"]),"run-batch"],input=encoded(batch),
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,timeout=600,check=False)
        statuses=report_batch(result)
        require(result.returncode==0 and statuses==["BETA_TURN_%d_EXIT_0"%i for i in range(1,6)])
        print("BETA_FIVE_NATIVE_RECEIPTS_PASS; test approval backend, file keychain",flush=True)
    except Exception:
        print("BETA_STOP_"+stage,flush=True)
        return 1
    return 0

if __name__=="__main__":
    sys.exit(run())
