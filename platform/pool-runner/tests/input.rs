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
    assert_eq!(record::plain(evil.as_bytes()), "ok[2J gnp.x\n\tnext");
    let tap = b"TAP version 13\n# ok 9 - printed by the project\nok 1 - a\n    ok 1 - inside\nnot ok 2 - b\nok x - no\nok 3 no dash\n";
    assert_eq!(record::tests(tap), vec![("a".to_string(), true), ("b".to_string(), false)]);
}
