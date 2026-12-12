package aegis.node.platform

// JVM check for EnrollWireShape (no APK): key names only, no values, the
// bearer never printed. Run: kotlinc EnrollWireShape.kt diagnostics/EnrollWireShapeCheck.kt

fun main() {
    val cred = "aaw_nod_" + "5".repeat(12) + "_" + "6".repeat(48)
    val data = """{"bound_tenant":"own_1111111111111111","credential":"$cred","max_nodes":3,
      "node":{"node_id":"nod_2","owner_id":"own_1","agent_id":null,"label":"Android","platform":"android","tags":[{"a":1,"b":2}],"status":"active"},
      "credential_record":{"credential_id":"nodcred_4","key_prefix":"aaw_nod_555555555555","issued_at":100,"revoked_at":null,"status":"ACTIVE"}}"""
    val ok = """{"schema_version":"aegis.hearthwork.v0","status":"OK","observed_at_utc":"x","provenance":{"source_of_truth":"c05_do","authoritative_ref":"r"},"error":null,"data":$data}"""
    val out = EnrollWireShape.lines(1, 200, ok.toByteArray())
    out.forEach(::println)
    check(out.none { it.contains(cred) || it.contains("own_1111") || it.contains("nod_2") })
    check(out[1] == "ENROLL_ENVELOPE keys=[data,error,observed_at_utc,provenance,schema_version,status] unknown=0 status=OK error=null")
    check(out[2] == "ENROLL_DATA keys=[bound_tenant,credential,credential_record,node] unknown=1")
    check(out[3] == "ENROLL_DATA_NODE keys=[agent_id,label,node_id,owner_id,platform,status] unknown=1")
    check(out[4] == "ENROLL_DATA_RECORD keys=[credential_id,issued_at,key_prefix,revoked_at,status] unknown=0")
    check(out.none { it.contains("max_nodes") || it.contains("tags") })
    val refused = """{ "schema_version" : "aegis.hearthwork.v0", "status" : "REFUSED", "error" : { "code" : "NODE_LIMIT", "message":"secret text here" }, "data" : null }"""
    val r = EnrollWireShape.lines(2, 200, refused.toByteArray()); r.forEach(::println)
    check(r[1] == "ENROLL_ENVELOPE keys=[data,error,schema_version,status] unknown=0 status=REFUSED error=code=NODE_LIMIT")
    check(r[2] == "ENROLL_DATA keys=absent")
    check(r.none { it.contains("secret") })
    val lower = """{"status":"ok-ish value","error":{"code":"lower case"}}"""
    val l = EnrollWireShape.lines(1, 200, lower.toByteArray()); l.forEach(::println)
    check(l[1] == "ENROLL_ENVELOPE keys=[error,status] unknown=0 status=OTHER error=code=OTHER")
    // Unknown upper-case values (FORGE T1 09:13Z): never printed, only OTHER.
    val unknown = """{"status":"SECRETTOKEN42","error":{"code":"AAW_NOD_ABCDEF"}}"""
    val u = EnrollWireShape.lines(1, 200, unknown.toByteArray()); u.forEach(::println)
    check(u[1] == "ENROLL_ENVELOPE keys=[error,status] unknown=0 status=OTHER error=code=OTHER")
    check(u.none { it.contains("SECRETTOKEN42") || it.contains("AAW_NOD") })
    check(EnrollWireShape.lines(1, 200, "not json".toByteArray()) == listOf("ENROLL_HTTP call=1 status=200 bytes=8 json=no"))
    check(EnrollWireShape.lines(1, 200, "{\"a\":".toByteArray()).last().endsWith("json=no"))
    check(EnrollWireShape.lines(1, 500, null) == listOf("ENROLL_HTTP call=1 status=500 bytes=-1"))
    val weird = """{"Bad Key":1,"x\"y":2}"""
    val w = EnrollWireShape.lines(1, 200, weird.toByteArray()); w.forEach(::println)
    check(w[1].startsWith("ENROLL_ENVELOPE keys=[] unknown=2"))
    // Unknown lower-case key names (AKI T2 09:21Z): counted, never printed.
    val extra = """{"status":"OK","private_identifier_123":1,"data":{"node":{"node_id":"x","other_name_9":2}}}"""
    val e = EnrollWireShape.lines(1, 200, extra.toByteArray()); e.forEach(::println)
    check(e[1] == "ENROLL_ENVELOPE keys=[data,status] unknown=1 status=OK error=absent")
    check(e[3] == "ENROLL_DATA_NODE keys=[node_id] unknown=1")
    check(e.none { it.contains("private_identifier") || it.contains("other_name") })
    println("SHAPE_TESTS PASS")
}
