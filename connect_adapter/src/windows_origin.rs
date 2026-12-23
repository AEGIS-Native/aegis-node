//! The one Hub origin this Windows host talks to (3209 shared pairing design:
//! the origin is the same config row as Linux, not a compiled constant).
//! Read once from `aegis-node-origin.txt` beside the host exe: one line, an
//! https origin accepted by node_pop::origin_ok. Missing, unreadable or
//! invalid = no origin, and every pairing, status and claim call fails closed.
pub(crate) const FILE:&str="aegis-node-origin.txt";
pub(crate) fn parse(raw:&str)->Option<String>{
    let line=raw.strip_suffix('\n').unwrap_or(raw);
    let line=line.strip_suffix('\r').unwrap_or(line);
    if line.contains(['\n','\r'])||!crate::node_pop::origin_ok(line){return None;}
    Some(line.to_owned())
}
#[cfg(not(test))]
pub(crate) fn origin_pin()->&'static str{
    static ORIGIN:std::sync::OnceLock<String>=std::sync::OnceLock::new();
    ORIGIN.get_or_init(||std::env::current_exe().ok()
        .and_then(|exe|exe.parent().map(|dir|dir.join(FILE)))
        .and_then(|file|std::fs::read_to_string(file).ok())
        .and_then(|raw|parse(&raw)).unwrap_or_default()).as_str()
}
#[cfg(test)]
pub(crate) fn origin_pin()->&'static str{"https://hub.example"}
/// True only for the configured, non-empty origin.
pub(crate) fn pinned(origin:&str)->bool{
    let p=origin_pin();!p.is_empty()&&origin==p
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn one_https_origin_line_or_nothing(){
        assert_eq!(parse("https://hub.aegishome.org\r\n").as_deref(),Some("https://hub.aegishome.org"));
        assert_eq!(parse("https://hub.aegishome.org").as_deref(),Some("https://hub.aegishome.org"));
        for bad in ["","\n","http://hub.aegishome.org","https://hub.aegishome.org/","https://hub.aegishome.org\nhttps://x.example",
            "https://HUB.aegishome.org","https://hub.aegishome.org:443"," https://hub.aegishome.org"]{
            assert!(parse(bad).is_none(),"{bad:?}");
        }
        assert!(pinned("https://hub.example")&&!pinned("")&&!pinned("https://other.example"));
    }
}
