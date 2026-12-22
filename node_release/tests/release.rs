//! The rules of docs/design/node-release-v1.md, and the shared vectors.
use aegis_node_release::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const STAGE: &str = "https://staging.example";
fn sk(n: u8) -> SigningKey { SigningKey::from_bytes(&[n; 32]) }
fn key(n: u8, test: bool) -> Key { Key { public: sk(n).verifying_key().to_bytes(), role: if n % 2 == 1 { Role::Primary } else { Role::Reserve }, test } } // odd: primary, even: reserve
fn b(c: char) -> String { c.to_string().repeat(64) }
fn file(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut v = json!({"schema":SCHEMA,"seq":7,"issued_at_ms":NOW-DAY,"expires_at_ms":NOW+DAY,"platform":"linux-x86_64","origin":STAGE,"version":"1.2.0",
        "build_manifest_sha256":b('b'),"url":format!("{STAGE}/node/1.2.0/a.tar.gz"),"sha256":b('c'),"bytes":1000,"share_percent":100,"stopped":[]});
    change(&mut v);
    serde_json::to_vec(&v).unwrap()
}
fn sign(n: u8, f: &[u8]) -> String { sk(n).sign(&[SIGNED_PREFIX, f].concat()).to_bytes().iter().map(|b| format!("{b:02x}")).collect() }
fn at<'a>(keys: &'a [Key], last: Option<&'a Seen>) -> Here<'a> { Here { keys, platform: "linux-x86_64", origin: STAGE, now_ms: NOW, last } }
fn go(change: impl FnOnce(&mut Value)) -> Result<Release, Refused> {
    let f = file(change);
    Release::check(&f, sign(1, &f).as_bytes(), &at(&[key(1, false)], None))
}
#[test]
fn the_signature_comes_first() {
    let keys = [key(1, false), key(2, false)];
    let f = file(|_| {});
    for n in [1, 2] { assert_eq!(Release::check(&f, sign(n, &f).as_bytes(), &at(&keys, None)).unwrap().version(), "1.2.0", "key in use and reserve"); }
    let s = sign(1, &f);
    assert!(Release::check(&f, format!("{s}\n").as_bytes(), &at(&keys, None)).is_ok());
    let refused = |f: &[u8], s: &str| assert_eq!(Release::check(f, s.as_bytes(), &at(&keys, None)).unwrap_err(), Refused::Signature);
    refused(&f, &sign(3, &f));
    for s in [String::new(), s[1..].into(), format!("{s}\n\n"), s.to_uppercase(), format!("{}g", &s[..127])] { refused(&f, &s); }
    for i in 0..f.len() { let mut g = f.clone(); g[i] ^= 1; refused(&g, &s); }
    // a signature over the bare file, and one over another kind of file
    let bare: String = sk(1).sign(&f).to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    refused(&f, &bare);
    // not even JSON: still "signature" when it is not signed, "format" only when it is
    refused(b"{", &sign(3, b"{"));
    assert_eq!(Release::check(b"{", sign(1, b"{").as_bytes(), &at(&keys, None)).unwrap_err(), Refused::Format);
    assert_eq!(Release::check(&vec![b' '; MAX_FILE + 1], b"", &at(&keys, None)).unwrap_err(), Refused::TooLarge);
}
#[test]
fn a_test_key_never_counts_for_the_real_hub() {
    let f = file(|v| { v["origin"] = json!(REAL_HUB); v["url"] = json!(format!("{REAL_HUB}/node/a")); });
    let check = |test| Release::check(&f, sign(1, &f).as_bytes(), &Here { origin: REAL_HUB, ..at(&[key(1, test)], None) }).map(|_| ());
    assert_eq!((check(true), check(false)), (Err(Refused::TestKey), Ok(())));
    let o = "http://127.0.0.1:8177";
    let f = file(|v| { v["origin"] = json!(o); v["url"] = json!(format!("{o}/a")); });
    let check = |test| Release::check(&f, sign(1, &f).as_bytes(), &Here { origin: o, ..at(&[key(1, test)], None) }).map(|_| ());
    assert_eq!((check(true), check(false)), (Ok(()), Err(Refused::Origin)), "plain http only for tests on this computer");
}
#[test]
fn every_field_has_its_limits() {
    let set = |k: &'static str, v: Value| move |f: &mut Value| f[k] = v;
    for (why, r) in [
        ("schema", go(set("schema", json!("aegis.node.release/v2")))), ("seq 0", go(set("seq", json!(0)))), ("seq text", go(set("seq", json!("7")))),
        ("life over 30 days", go(set("issued_at_ms", json!(NOW - 30 * DAY)))), ("expires first", go(set("expires_at_ms", json!(NOW - 2 * DAY)))),
        ("empty version", go(set("version", json!("")))), ("version with a line end", go(set("version", json!("1\n2")))), ("long version", go(set("version", json!("1".repeat(33))))),
        ("build", go(set("build_manifest_sha256", json!(b('B'))))), ("sha", go(set("sha256", json!("c")))), ("no bytes", go(set("bytes", json!(0)))), ("too big", go(set("bytes", json!(MAX_ARCHIVE + 1)))),
        ("share", go(set("share_percent", json!(101)))), ("stopped", go(set("stopped", json!(["x"])))), ("65 stopped", go(set("stopped", json!(vec![b('d'); 65])))),
        ("dots", go(set("url", json!(format!("{STAGE}/node/../a"))))), ("query", go(set("url", json!(format!("{STAGE}/a?b=c"))))), ("space", go(set("url", json!(format!("{STAGE}/a b"))))),
        ("unknown field", go(set("note", json!(1)))), ("missing field", go(|f| { f.as_object_mut().unwrap().remove("stopped"); })),
    ] { assert_eq!(r.map(|_| ()).unwrap_err(), Refused::Format, "{why}"); }
    let f = String::from_utf8(file(|_| {})).unwrap().replacen("{", "{\"seq\":9,", 1);
    assert_eq!(Release::check(f.as_bytes(), sign(1, f.as_bytes()).as_bytes(), &at(&[key(1, false)], None)).unwrap_err(), Refused::Format, "a field twice");
    for u in ["https://staging.example.evil/a", "https://other.example/a", "https://staging.example@evil/a", STAGE] { assert_eq!(go(set("url", json!(u))).unwrap_err(), Refused::Origin, "{u}"); }
    assert_eq!(go(set("origin", json!("https://other.example"))).unwrap_err(), Refused::Origin);
    assert_eq!(go(set("platform", json!("android"))).unwrap_err(), Refused::Platform);
}
#[test]
fn time_and_number_only_go_forward() {
    let at_time = |now_ms| { let f = file(|_| {}); Release::check(&f, sign(1, &f).as_bytes(), &Here { now_ms, ..at(&[key(1, false)], None) }).map(|_| ()) };
    assert_eq!(at_time(NOW + DAY - 1), Ok(()));
    assert_eq!(at_time(NOW + DAY), Err(Refused::Expired));
    assert_eq!((at_time(NOW - DAY - 600_000), at_time(NOW - DAY - 600_001)), (Ok(()), Err(Refused::NotYet)));
    let first = go(|_| {}).unwrap();
    let next = |f: Vec<u8>| Release::check(&f, sign(1, &f).as_bytes(), &at(&[key(1, false)], Some(first.seen()))).map(|_| ());
    assert_eq!(next(file(|_| {})), Ok(()), "the same file again");
    assert_eq!(next(file(|v| v["share_percent"] = json!(50))), Err(Refused::Older), "same number, other bytes");
    assert_eq!(next(file(|v| v["seq"] = json!(6))), Err(Refused::Older));
    assert_eq!(next(file(|v| { v["seq"] = json!(8); v["version"] = json!("1.1.0"); })), Ok(()), "an older build with a higher number is a repair");
}
#[test]
fn the_reserve_replaces_a_lost_or_stolen_primary_for_good() {
    let old = [key(1, false), key(2, false)];
    let check = |keys: &[Key], n: u8, seq: u64, last: Option<&Seen>| { let f = file(|v| v["seq"] = json!(seq)); Release::check(&f, sign(n, &f).as_bytes(), &at(keys, last)).map(|r| r.seen().clone()) };
    let stolen = check(&old, 1, u64::MAX, None).unwrap(); // the thief used up the numbers
    assert!(stolen.retired.is_empty());
    let turned = check(&old, 2, 3, Some(&stolen)).unwrap();
    assert_eq!((turned.seq, turned.retired.len()), (3, 1));
    assert_eq!(check(&old, 1, 100, Some(&turned)), Err(Refused::RetiredKey));
    assert_eq!(check(&old, 2, 2, Some(&turned)), Err(Refused::Older), "the number starts anew once, not every time");
    assert_eq!(check(&old, 3, 4, Some(&turned)), Err(Refused::Signature), "a third key");
    // the build that came with it knows new keys; the old ones stay out
    let new = [key(3, false), key(4, false)];
    let next = check(&new, 3, 4, Some(&turned)).unwrap();
    assert_eq!(next.retired, turned.retired);
    assert_eq!(check(&new, 1, 5, Some(&next)), Err(Refused::Signature));
    let again = check(&new, 4, 1, Some(&next)).unwrap();
    assert_eq!(again.retired.len(), 2, "a second change of keys");
    assert_eq!(check(&new, 3, 9, Some(&again)), Err(Refused::RetiredKey));
}
#[test]
fn the_share_grows_and_keeps_who_was_in() {
    let (builds, auto) = (Builds::first(&b('a')).unwrap(), By::Itself { auto_update: true });
    let inside = |share: u8| { let r = go(|v| v["share_percent"] = json!(share)).unwrap(); (0..2000).map(|n| r.offer(&builds, Some(&format!("nod_{n:016x}")), auto) == Offer::Update).collect::<Vec<_>>() };
    let (none, five, half, all) = (inside(0), inside(5), inside(50), inside(100));
    let count = |v: &[bool]| v.iter().filter(|x| **x).count();
    assert!(count(&none) == 0 && (60..=140).contains(&count(&five)) && (900..=1100).contains(&count(&half)) && count(&all) == 2000, "{} {}", count(&five), count(&half));
    assert!(five.iter().zip(&half).all(|(a, b)| !a || *b));
    let r = go(|v| v["share_percent"] = json!(99)).unwrap();
    assert_eq!((r.offer(&builds, None, auto), r.offer(&builds, None, By::Owner)), (Offer::Later, Offer::Update));
}
#[test]
fn an_offer_respects_the_owner_the_stop_and_the_past() {
    let auto = By::Itself { auto_update: true };
    let r = go(|_| {}).unwrap();
    let mut a = Builds::first(&b('a')).unwrap();
    assert_eq!((r.offer(&a, None, By::Itself { auto_update: false }), r.offer(&a, None, auto)), (Offer::TurnedOff, Offer::Update));
    assert!(r.archive_fits(1000, &b('c')) && !r.archive_fits(999, &b('c')) && !r.archive_fits(1000, &b('d')));
    let s = go(|v| v["stopped"] = json!([b('b')])).unwrap();
    assert_eq!((s.offer(&a, None, By::Owner), s.is_stopped(&b('b')), s.is_stopped(&b('a'))), (Offer::Stopped, true, false));
    assert!(a.try_new(&b('b'), true));
    assert_eq!(r.offer(&a, None, auto), Offer::Newest);
    a.failed();
    assert_eq!(r.offer(&a, None, auto), Offer::FailedHere);
}
#[test]
fn a_build_that_does_not_prove_itself_goes_back_alone() {
    let mut x = Builds::first(&b('a')).unwrap();
    assert!(Builds::first("x").is_none() && !x.try_new(&b('a'), true) && !x.try_new("x", true));
    assert_eq!((x.start(), x.failed()), (Start::Run, None), "nothing to go back to");
    let mut x = Builds::first(&b('a')).unwrap();
    assert!(x.try_new(&b('b'), true) && !x.try_new(&b('c'), true), "one try at a time");
    assert_eq!((x.start(), x.start(), x.start()), (Start::Run, Start::Run, Start::WentBack(b('a'))));
    assert_eq!((x.current.clone(), x.trying, x.bad.clone(), x.start()), (b('a'), None, vec![b('b')], Start::Run));
    // no network does not count, for as long as it takes
    assert!(x.try_new(&b('c'), true));
    for _ in 0..50 { assert_eq!(x.start(), Start::Run); x.no_network(); }
    x.start();
    x.good();
    assert_eq!(x.start(), Start::Run);
    assert_eq!((x.current.as_str(), x.before.as_deref()), (b('c').as_str(), Some(b('a').as_str())));
    assert!(!x.try_new(&b('b'), true), "it failed here before");
    // a failed local qualification after "good" still goes back, once
    assert_eq!((x.failed(), x.failed()), (Some(b('a')), None));
    // every state survives storing
    assert_eq!(serde_json::from_slice::<Builds>(&serde_json::to_vec(&x).unwrap()).unwrap(), x);
    for i in 0..40u8 { let n = format!("{i:064x}"); assert!(x.try_new(&n, true)); x.failed(); }
    assert_eq!(x.bad.len(), 16);
}
#[test]
fn without_a_way_back_the_repaired_build_still_comes() {
    // Android refuses an older version (found by REX)
    let mut x = Builds::first(&b('a')).unwrap();
    assert!(x.try_new(&b('d'), false) && x.before.is_none());
    assert_eq!((x.start(), x.start(), x.start()), (Start::Run, Start::Run, Start::Run));
    assert_eq!((x.current.clone(), x.trying, x.works()), (b('d'), None, false), "it stays, but does no work");
    let r = go(|_| {}).unwrap();
    assert_eq!(r.offer(&x, None, By::Itself { auto_update: true }), Offer::Update);
    // also with a way back: never back to the broken one
    assert!(x.try_new(&b('b'), true) && x.before.is_none() && x.works());
    x.good();
    assert!(x.try_new(&b('c'), true) && x.before == Some(b('b')));
}
#[test]
fn the_shared_vectors() {
    let v: Value = serde_json::from_slice(include_bytes!("data/release_vectors.json")).unwrap();
    let read = |k: &str| -> [u8; 32] { (0..32).map(|i| u8::from_str_radix(&v[k].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap() };
    let keys = [Key { public: read("public_key"), role: Role::Primary, test: true }, Key { public: read("reserve_public_key"), role: Role::Reserve, test: true }];
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let last = c["last"].is_object().then(|| serde_json::from_value::<Seen>(c["last"].clone()).unwrap());
        let r = Release::check(c["file"].as_str().unwrap().as_bytes(), c["signature"].as_str().unwrap().as_bytes(), &at(&keys, last.as_ref()));
        assert_eq!(r.map_or_else(|e| format!("{e:?}"), |_| "ok".into()), c["answer"], "{}", c["name"]);
    }
    assert!(cases.len() >= 8);
}
/// Writes the vectors; run by hand: `cargo test write_vectors -- --ignored`. Primary: 32 times 0x01, reserve: 32 times 0x02.
#[test]
#[ignore]
fn write_vectors() {
    let f = file(|_| {});
    let case = |name: &str, answer: &str, f: Vec<u8>, s: String| json!({"name":name,"answer":answer,"file":String::from_utf8(f).unwrap(),"signature":s});
    let own = |name: &str, answer: &str, f: Vec<u8>| { let s = sign(1, &f); case(name, answer, f, s) };
    let cases = vec![own("good", "ok", f.clone()), case("reserve key", "ok", f.clone(), sign(2, &f)), case("a third key", "Signature", f.clone(), sign(3, &f)), case("changed byte", "Signature", file(|v| v["seq"] = json!(8)), sign(1, &f)),
        own("other platform", "Platform", file(|v| v["platform"] = json!("windows-x86_64"))), own("other Hub", "Origin", file(|v| v["origin"] = json!(REAL_HUB))),
        own("expired", "Expired", file(|v| { v["issued_at_ms"] = json!(NOW - 3 * DAY); v["expires_at_ms"] = json!(NOW - DAY); })), own("from the future", "NotYet", file(|v| { v["issued_at_ms"] = json!(NOW + DAY); v["expires_at_ms"] = json!(NOW + 2 * DAY); })),
        own("unknown field", "Format", file(|v| v["note"] = json!(1))), own("archive elsewhere", "Origin", file(|v| v["url"] = json!("https://other.example/a")))];
    let public = |n: u8| -> String { sk(n).verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect() };
    let mut cases = cases;
    for (name, answer, n, seq, retired) in [("lower number", "Older", 1, 8, vec![]), ("reserve takes over in spite of the number", "ok", 2, u64::MAX, vec![]), ("retired primary", "RetiredKey", 1, 1, vec![public(1)]), ("reserve again, lower number", "Older", 2, 8, vec![public(1)])] {
        let mut c = case(name, answer, f.clone(), sign(n, &f));
        c["last"] = json!({"seq":seq,"sha256":b('e'),"retired":retired});
        cases.push(c);
    }
    std::fs::write("tests/data/release_vectors.json", serde_json::to_string_pretty(&json!({"about":"TEST KEY ONLY. platform linux-x86_64, origin https://staging.example, now_ms 1800000000000, last = what the earlier file left, if any","now_ms":NOW,"public_key":public(1),"reserve_public_key":public(2),"cases":cases})).unwrap() + "\n").unwrap();
}
