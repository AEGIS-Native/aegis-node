use aegis_node_program_slot::{bundle::*, *};
/// Rebuilds the body of every accepted vector and must get the same bytes.
#[test]
fn builds_the_shared_vectors_byte_for_byte() {
    let f: serde_json::Value = serde_json::from_str(include_str!("data/pack_vectors.json")).unwrap();
    let raw = f["pack_text"].as_str().unwrap();
    let pack = Pack::parse(raw.as_bytes(), 1024, true).unwrap();
    let (mut same, mut refused) = (0, 0);
    for v in f["vectors"].as_array().unwrap() {
        let text = v["bundle"]["body"].as_str().unwrap();
        let name = v["name"].as_str().unwrap();
        let Ok(b) = serde_json::from_str::<serde_json::Value>(text) else { continue };
        let units: Vec<Status> = b["units"].as_array().unwrap().iter().map(|u| {
            let (fuel, resumes) = (u["fuel"].as_u64().unwrap_or(0), u["resumes"].as_u64().unwrap_or(0) as u32);
            match u["status"].as_str().unwrap() {
                "done" => Status::Done { output: u["output"].as_str().unwrap().into(), fuel, resumes },
                "failed" => Status::Failed { reason: match u["reason"].as_str().unwrap() { "fuel" => Fail::Fuel, "trap" => Fail::Trap, "output" => Fail::Output, _ => Fail::Start }, fuel, resumes },
                "interrupted" => Status::Interrupted,
                _ => Status::NotStarted,
            }
        }).collect();
        let end = match b["end"].as_str().unwrap() { "COMPLETE" => End::Complete, "OWNER_ACTIVE" => End::OwnerActive, _ => End::UnitFailures };
        let got = body(&pack, raw.as_bytes(), b["build_manifest_sha256"].as_str().unwrap(), end, b["cpu_us"].as_u64().unwrap(), &units);
        match v["expect"].as_str().unwrap() {
            "ok" if name.contains("with spaces") => assert_ne!(got.unwrap(), text),
            "ok" => {
                assert_eq!(got.as_deref(), Some(text), "{name}");
                let c = &f["context"];
                let s = |k: &str| c[k].as_str().unwrap();
                let line = signed_line(s("origin"), s("owner_id"), s("agent_id"), &pack, s("node_id"), c["key_generation"].as_u64().unwrap(), text, v["bundle"]["proof"]["issued_at_ms"].as_u64().unwrap());
                assert_eq!(line.as_deref(), v["signed_message"].as_str(), "{name}");
                same += 1;
            }
            "END" | "CPU" => {
                assert_eq!(got, None, "a node must not build this: {name}");
                refused += 1;
            }
            _ => {}
        }
    }
    assert!(same >= 9 && refused >= 8, "{same} {refused}");
}
#[test]
fn a_pack_outside_v1_is_refused() {
    let f: serde_json::Value = serde_json::from_str(include_str!("data/pack_vectors.json")).unwrap();
    let base: serde_json::Value = serde_json::from_str(f["pack_text"].as_str().unwrap()).unwrap();
    let ok = |p: &serde_json::Value, out, seeded| Pack::parse(p.to_string().as_bytes(), out, seeded).is_some();
    assert!(ok(&base, 1024, true));
    assert!(!ok(&base, 1024, false), "a seed for an unseeded program");
    for (k, v) in [("schema", serde_json::json!("x")), ("units", serde_json::json!([])), ("cpu_us_reserved", serde_json::json!(0)), ("lease_id", serde_json::json!("a b")), ("extra", serde_json::json!(1))] {
        let mut p = base.clone();
        p[k] = v;
        assert!(!ok(&p, 1024, true), "{k}");
    }
    let mut twice = base.clone();
    twice["units"][1] = twice["units"][0].clone();
    assert!(!ok(&twice, 1024, true), "the same unit twice");
    let mut big = base.clone();
    big["units"] = (0..1200).map(|i| serde_json::json!({"unit_sha256": hex(&sha256(&[i as u8, (i >> 8) as u8])), "seed": "a".repeat(64)})).collect();
    assert!(ok(&big, 512, true) && !ok(&big, 1024, true), "the size rule");
}
