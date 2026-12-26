use pool_runner::{input::*, record, Stop};

#[test]
fn the_hash_is_the_one_the_hub_writes() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let rows = v.as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for r in rows {
        let s = |k: &str| r[k].as_str().unwrap();
        assert_eq!(sha256_hex(s("text").as_bytes()), s("artifact_sha256"), "{}", s("name"));
        assert_eq!(input_sha256(s("repository"), s("commit"), s("text")), s("input_sha256"), "{}", s("name"));
    }
}
fn handed(change: impl Fn(&mut serde_json::Value)) -> Option<Input> {
    let (r, c, t) = ("AEGIS-Native/aegis-poc-system", "4d00ebc2f0ca6b057ce9943c35392227893d659b", "x");
    let mut v = serde_json::json!({"ask_id": "ask_1", "kind": KIND, "repository": r, "commit": c, "text": t, "input_sha256": input_sha256(r, c, t)});
    change(&mut v);
    // A wrong repository or commit with its own right hash is wrong still.
    if v["input_sha256"] != "0" {
        v["input_sha256"] = input_sha256(v["repository"].as_str().unwrap_or(""), v["commit"].as_str().unwrap_or(""), v["text"].as_str().unwrap_or("")).into();
    }
    Input::parse(v.to_string().as_bytes())
}
#[test]
fn a_run_has_one_form() {
    assert!(handed(|_| {}).is_some());
    let bad: &[(&str, &str)] = &[("input_sha256", "0"), ("kind", "node-test/2"), ("kind", "sh"), ("commit", "main"), ("commit", "4D00EBC2F0CA6B057CE9943C35392227893D659B"), ("ask_id", ""), ("ask_id", "a b"),
        ("repository", "one"), ("repository", "a/b/c"), ("repository", "../x"), ("repository", "a/.."), ("repository", "a/b?x=1"), ("repository", "a/b#"), ("repository", "a@evil.example/b"), ("repository", "a/")];
    assert!(handed(|j| j["kind"] = "node-project/1".into()).is_some());
    // The base has no text, and nothing else is without one.
    let bare = |kind: &str, text: &str| handed(|j| {
        j["kind"] = kind.into();
        j["text"] = text.into();
    });
    assert!(bare("node-project-base/1", "").is_some());
    for (kind, text) in [("node-project-base/1", "x"), ("node-project/1", ""), ("node-test/1", "")] {
        assert_eq!(bare(kind, text), None, "{kind} {text}");
    }
    for (k, v) in bad {
        assert_eq!(handed(|j| j[*k] = (*v).into()), None, "{k}={v}");
    }
    assert_eq!(handed(|j| j["more"] = 1.into()), None);
    assert_eq!(handed(|j| j["text"] = "x".repeat(MAX_TEXT + 1).into()), None);
    assert!(handed(|j| j["text"] = "x".repeat(MAX_TEXT).into()).is_some());
}
fn one(path: &str, more: &str) -> String {
    format!("diff --git a/{path} b/{path}\n{more}--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+x\n")
}
#[test]
fn the_diff_is_found_and_nothing_else() {
    let d = one("a.js", "new file mode 100644\n");
    for t in [d.clone(), format!("Dear reviewer,\n\n{d}"), format!("```diff\n{d}```\nbye\ndiff --git a/z b/z\n"), d.replace('\n', "\r\n").replace('\r', "")] {
        assert_eq!(diff(&t).as_deref(), Ok(d.as_str()), "{t}");
    }
    // A fence that the project itself writes has a sign before it.
    let md = "diff --git a/R.md b/R.md\n--- a/R.md\n+++ b/R.md\n@@ -1 +1,3 @@\n x\n+```\n+```\n";
    assert_eq!(diff(md).as_deref(), Ok(md));
    for t in ["", "words", " diff --git a/x b/x", "```\ncode\n```"] {
        assert_eq!(diff(t), Err(Stop::NoDiff), "{t}");
    }
    assert_eq!(diff(&(0..=MAX_FILES).map(|n| one(&format!("f{n}"), "")).collect::<String>()), Err(Stop::TooManyFiles));
}
#[test]
fn paths_links_and_binaries_are_refused() {
    for p in ["../x", "a/../x", "/etc/x", ".git/config", "a/.GIT/x", "a//b", "./a", "a\\b", "a\u{202e}b", "a;b"] {
        assert_eq!(diff(&one(p, "")), Err(Stop::Path), "{p}");
    }
    for p in [".gitignore", ".github/w.yml", "a-b_c+d@1/x.test.mjs"] {
        assert!(diff(&one(p, "")).is_ok(), "{p}");
    }
    assert_eq!(diff("diff --git a/a b/a\nsimilarity index 100%\nrename from a\nrename to ../../x\n"), Err(Stop::Path));
    for m in ["new file mode 120000\n", "new file mode 160000\n", "old mode 100644\nnew mode 120000\n", "new file mode 104755\n"] {
        assert_eq!(diff(&one("a", m)), Err(Stop::Link), "{m}");
    }
    assert_eq!(diff("diff --git a/a b/a\nnew file mode 100644\nGIT binary patch\nliteral 1\n"), Err(Stop::Binary));
}
#[test]
fn the_projects_words_stay_the_projects_words() {
    let evil = "ok\u{1b}[2J \u{202e}gnp\u{200b}.\u{feff}x\r\u{7}\n\tnext";
    assert_eq!(record::plain(evil.as_bytes()), "ok gnp.x\n\tnext");
    let tap = b"TAP version 13\n# ok 9 - printed by the project\nok 1 - a\n    ok 1 - inside\nnot ok 2 - b\nok x - no\nok 3 no dash\n";
    assert_eq!(names(tap, &[]), "a+ b-");
}
fn names(tap: &[u8], files: &[&str]) -> String {
    let files = files.iter().map(|f| f.to_string()).collect();
    record::tests(tap, &files).iter().map(|(n, ok)| format!("{n}{}", if *ok { '+' } else { '-' })).collect::<Vec<_>>().join(" ")
}
/// Lines as node 24.13 writes them (seen 2026-12-24).
#[test]
fn only_what_ran_is_a_test() {
    let end = |t: &str| format!("  ---\n  type: '{t}'\n  ...\n");
    let (t, s) = (end("test"), end("suite"));
    let files = ["empty.test.mjs", "sub/print.test.mjs", "broken.test.mjs"];
    for (tap, want) in [
        (format!("ok 1 - empty.test.mjs\n{t}"), ""),
        (format!("# hi\nok 2 - sub/print.test.mjs\n{t}"), ""),
        (format!("not ok 1 - broken.test.mjs\n{t}"), "broken.test.mjs-"),
        (format!("ok 1 - other.test.mjs\n{t}"), "other.test.mjs+"),
        (format!("ok 1 - s \\# one # SKIP\n{t}ok 2 - later # TODO\n{t}not ok 3 - fails # TODO why\n{t}"), ""),
        (format!("ok 1 - h \\# SKIP x\n{t}"), "h \\# SKIP x+"),
        (format!("ok 1 - hollow\n{s}"), ""),
        (format!("not ok 1 - hollow\n{s}"), "hollow-"),
        (format!("    ok 1 - in\n      ---\n      type: 'test'\n      ...\n    1..1\nok 1 - full\n{s}ok 2 - hollow\n{s}"), "full+"),
        (format!("    ok 1 - out # SKIP\n      ---\n      type: 'test'\n      ...\n    1..1\nok 1 - full\n{s}"), ""),
    ] {
        assert_eq!(names(tap.as_bytes(), &files), want, "{tap}");
    }
}
#[test]
fn empty_lines_and_line_ends_are_no_part_of_a_hunk() {
    let (a, b) = (one("a", ""), one("b", ""));
    let read = |t: &str| without_empty_ends(&diff(t).unwrap());
    assert_eq!(read(&format!("{a}\n\n{b}\n")), format!("{a}{b}"));
    // The whole text over Windows, and a file that has such ends itself.
    assert_eq!(read(&format!("{a}{b}").replace('\n', "\r\n")), format!("{a}{b}"));
    let own = a.replace("+x\n", "+x\r\n");
    assert_eq!(read(&own), own);
}
#[test]
fn the_longest_record_fits_into_what_the_machine_hands_out() {
    use pool_runner::cage::{End, Ran};
    let i = Input { ask_id: "a".repeat(96), ..handed(|_| {}).unwrap() };
    for sign in ["\"", "\\", "\u{1f6e1}", "\u{ac00}", "x", "\u{0}"] {
        let tap: String = (1..=300).map(|n| format!("ok {n} - {}\n", sign.repeat(4000))).collect();
        let found = record::tests(tap.as_bytes(), &Default::default());
        assert!(found.len() == 300 && found.iter().all(|(n, _)| n.len() <= 120), "{sign:?}");
        let r = Ran { end: End::Exit(0), stdout: None, out: sign.repeat(1 << 18).into(), log_sha256: "f".repeat(64), log_bytes: u64::MAX, took: Default::default() };
        let mut v = record::ran(&i, &r, Some(&found), u64::MAX, u64::MAX);
        record::Project { own: Some(sign.repeat(4000)), scripts_set_back: Some(false), parts_changed: Some(false), parts: Some(3000), parts_unbuilt: Some(3000), known: true }.add(&mut v);
        let s = v.to_string();
        assert!(s.len() <= 64 * 1024, "{sign:?}: {}", s.len());
        assert!(s.contains("\"tests_seen\":300") && s.contains("\"tests_ok\":300"), "{sign:?}");
    }
}

/// A server that is silent, or that stops in the middle, costs one short try;
/// the next one begins anew and brings the whole file, not a piece and a file.
#[test]
fn a_line_that_stalls_is_given_up_and_asked_again() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/x", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for (n, s) in l.incoming().enumerate() {
            let mut s = s.unwrap();
            let _ = s.read(&mut [0u8; 4096]);
            let _ = s.write_all(if n == 0 { b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123".as_slice() } else { b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789" });
            held.push(s); // open and silent
        }
    });
    let started = std::time::Instant::now();
    assert_eq!(pool_runner::fetch::tries(&url, "=http").unwrap(), b"0123456789");
    let took = started.elapsed().as_secs();
    assert!((11..20).contains(&took), "{took} s");
}

#[test]
fn foundry_counts_only_complete_results() {
    use pool_runner::cage::{End, Ran};
    let i = handed(|j| j["kind"] = KIND_FOUNDRY.into()).unwrap();
    assert!(!i.project());
    assert!(handed(|j| {
        j["kind"] = KIND_FOUNDRY.into();
        j["text"] = "".into();
    }).is_none());
    let run = |s: &str, end, extra| {
        let r = Ran { end, stdout: Some(s.as_bytes().to_vec()), out: s.as_bytes().to_vec(), log_bytes: s.len() as u64 + extra,
            log_sha256: sha256_hex(s.as_bytes()), took: Default::default() };
        record::ran(&i, &r, None, 1, 2)
    };
    let good = r#"{"T":{"test_results":{"one()":{"status":"Success"},"two()":{"status":"Skipped"}}}}"#;
    let v = run(good, End::Exit(0), 0);
    assert_eq!(v["outcome"], "ENDED_OK");
    assert_eq!(v["tests_seen"], 1);
    assert_eq!(v["tests_ok"], 1);
    assert_eq!(v["tests"][0]["name"], "one() · T");
    let bad = good.replace("Skipped", "Failure");
    let v = run(&bad, End::Exit(1), 0);
    assert_eq!(v["outcome"], "ENDED_ERROR");
    assert_eq!(v["exit_code"], 1);
    assert_eq!(v["tests_seen"], 2);
    assert_eq!(v["tests_ok"], 1);
    for s in ["{}", "Nothing to compile\n", &good.replace("Success", "Skipped")] {
        assert_eq!(run(s, End::Exit(0), 0)["outcome"], "NO_TESTS");
    }
    for s in ["", "{", "[]", r#"{"T":{}}"#, &bad, &good.replace("Skipped", "Unknown")] {
        let v = run(s, End::Exit(0), 0);
        assert_eq!(v["outcome"], "ENDED_ERROR");
        assert!(v["exit_code"].is_null());
    }
    assert_eq!(run(good, End::Exit(0), 1)["outcome"], "ENDED_ERROR");
    assert_eq!(run(good, End::Exit(1), 0)["outcome"], "ENDED_ERROR");
    assert_eq!(run(good, End::Limit("time"), 0)["outcome"], "STOPPED_AT_LIMIT");
}
