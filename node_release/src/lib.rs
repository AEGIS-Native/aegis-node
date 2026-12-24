//! Which build may this node install? (docs/design/node-release-v1.md)
//! One answer for Linux, Windows and Android. The platform reads the clock,
//! the network and the disk and hands the values in; nothing here does.
//!
//! Order for a platform: `Release::check` -> `offer` -> load the archive ->
//! `archive_fits` -> unpack, compare with the package manifest -> `Builds::try_new`
//! while no unit runs -> `Builds::start` at every start -> `good` or `failed`.
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod keys;
pub const SCHEMA: &str = "aegis.node.release/v1";
/// The signature covers these bytes and then the file, byte for byte.
pub const SIGNED_PREFIX: &[u8] = b"aegis.node.release/v1\n";
pub const REAL_HUB: &str = "https://hub.aegishome.org";
pub const MAX_FILE: usize = 64 * 1024;
pub const MAX_ARCHIVE: u64 = 200_000_000;
const MAX_LIFE_MS: u64 = 30 * 86_400_000;
/// A clock may be a little behind the Hub's.
const CLOCK_MS: u64 = 10 * 60_000;
const MAX_STOPPED: usize = 64;

/// The primary signs every release. The reserve lies in escrow and signs only to
/// replace a primary that was lost or stolen (decision 48266).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Primary,
    Reserve,
}
/// A key built into the program. A program that knows a test key never accepts
/// it for the real Hub.
#[derive(Clone, Copy)]
pub struct Key {
    pub public: [u8; 32],
    pub role: Role,
    pub test: bool,
}
/// What the last accepted file leaves behind: its number, the hash of its bytes
/// and the primary keys a reserve has retired. They stay retired in every later
/// build of this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub seq: u64,
    pub sha256: String,
    pub retired: Vec<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    TooLarge,
    Signature,
    /// Signed by a primary that the reserve has replaced.
    RetiredKey,
    TestKey,
    Format,
    Platform,
    Origin,
    Expired,
    NotYet,
    /// Lower number than the last one, or the same number with other bytes.
    Older,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: String,
    seq: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    platform: String,
    origin: String,
    version: String,
    build_manifest_sha256: String,
    url: String,
    sha256: String,
    bytes: u64,
    share_percent: u8,
    stopped: Vec<String>,
}
/// A release whose signature, place and time were checked. No other way to get one.
#[derive(Debug, Clone)]
pub struct Release {
    w: Wire,
    seen: Seen,
}
/// What the platform knows when it asks.
pub struct Here<'a> {
    pub keys: &'a [Key],
    pub platform: &'a str,
    pub origin: &'a str,
    pub now_ms: u64,
    pub last: Option<&'a Seen>,
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn unhex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    for (o, p) in out.iter_mut().zip(s.chunks_exact(2)) {
        *o = digit(p[0])? << 4 | digit(p[1])?;
    }
    Some(out)
}
impl Release {
    /// `file`: the exact bytes of release.json. `signature`: release.sig, 128
    /// lowercase hex digits and at most one line end.
    pub fn check(file: &[u8], signature: &[u8], here: &Here<'_>) -> Result<Self, Refused> {
        if file.len() > MAX_FILE {
            return Err(Refused::TooLarge);
        }
        let sig = signature.strip_suffix(b"\n").unwrap_or(signature);
        let sig = Signature::from_bytes(&unhex::<64>(sig).ok_or(Refused::Signature)?);
        let signed = [SIGNED_PREFIX, file].concat();
        // Nothing of the file is read before this line is passed.
        let key = here.keys.iter().find(|k| VerifyingKey::from_bytes(&k.public).is_ok_and(|v| v.verify_strict(&signed, &sig).is_ok())).ok_or(Refused::Signature)?;
        let mut retired = here.last.map_or_else(Vec::new, |l| l.retired.clone());
        if retired.contains(&hex(&key.public)) {
            return Err(Refused::RetiredKey);
        }
        if key.test && here.origin == REAL_HUB {
            return Err(Refused::TestKey);
        }
        let w: Wire = serde_json::from_slice(file).map_err(|_| Refused::Format)?;
        if w.platform != here.platform {
            return Err(Refused::Platform);
        }
        let web = here.origin.starts_with("https://") || (key.test && here.origin.starts_with("http://127.0.0.1:"));
        if w.origin != here.origin || !web {
            return Err(Refused::Origin);
        }
        let path = w.url.strip_prefix(&w.origin).filter(|p| p.starts_with('/')).ok_or(Refused::Origin)?;
        let text = |s: &str| (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        let ok = w.schema == SCHEMA
            && w.seq > 0
            && w.issued_at_ms < w.expires_at_ms
            && w.expires_at_ms - w.issued_at_ms <= MAX_LIFE_MS
            && text(&w.version)
            && is_sha256(&w.build_manifest_sha256)
            && is_sha256(&w.sha256)
            && (1..=MAX_ARCHIVE).contains(&w.bytes)
            && w.share_percent <= 100
            && w.stopped.len() <= MAX_STOPPED
            && w.stopped.iter().all(|s| is_sha256(s))
            && w.url.len() <= 512
            && !path.contains("..")
            && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
        if !ok {
            return Err(Refused::Format);
        }
        if here.now_ms >= w.expires_at_ms {
            return Err(Refused::Expired);
        }
        if w.issued_at_ms > here.now_ms.saturating_add(CLOCK_MS) {
            return Err(Refused::NotYet);
        }
        let sha256 = hex(&Sha256::digest(file));
        // The first file of a reserve ends the time of the primary beside it. A
        // thief may have used up the numbers, so this one file starts anew.
        let primary = here.keys.iter().find(|k| k.role == Role::Primary).map(|k| hex(&k.public));
        let takes_over = match primary.filter(|p| key.role == Role::Reserve && !retired.contains(p)) {
            Some(p) => {
                retired.push(p);
                true
            }
            None => false,
        };
        if !takes_over && here.last.is_some_and(|l| w.seq < l.seq || (w.seq == l.seq && sha256 != l.sha256)) {
            return Err(Refused::Older);
        }
        let seen = Seen { seq: w.seq, sha256, retired };
        Ok(Self { w, seen })
    }
    /// Store this BEFORE acting on the release: it is the lower limit from now on.
    pub fn seen(&self) -> &Seen {
        &self.seen
    }
    pub fn version(&self) -> &str {
        &self.w.version
    }
    pub fn build(&self) -> &str {
        &self.w.build_manifest_sha256
    }
    pub fn url(&self) -> &str {
        &self.w.url
    }
    /// Stop loading at this size.
    pub fn bytes(&self) -> u64 {
        self.w.bytes
    }
    /// Asked after loading and before anything of the archive is opened.
    pub fn archive_fits(&self, bytes: u64, sha256: &str) -> bool {
        bytes == self.w.bytes && sha256 == self.w.sha256
    }
    pub fn is_stopped(&self, build: &str) -> bool {
        self.w.stopped.iter().any(|s| s == build)
    }
    /// Is this node in the share? It follows from the node and the build alone,
    /// so a larger share keeps everybody who was in the smaller one.
    fn in_share(&self, node_id: Option<&str>) -> bool {
        match (self.w.share_percent, node_id) {
            (100, _) => true,
            (share, Some(id)) => {
                let d = Sha256::digest(format!("{id}/{}", self.w.build_manifest_sha256));
                u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 100 < u32::from(share)
            }
            _ => false,
        }
    }
    pub fn offer(&self, builds: &Builds, node_id: Option<&str>, by: By) -> Offer {
        if by == (By::Itself { auto_update: false }) {
            Offer::TurnedOff
        } else if builds.current == self.w.build_manifest_sha256 {
            Offer::Newest
        } else if self.is_stopped(&self.w.build_manifest_sha256) {
            Offer::Stopped
        } else if builds.trying.is_some() {
            Offer::StillTrying
        } else if builds.bad.contains(&self.w.build_manifest_sha256) {
            Offer::FailedHere
        } else if by != By::Owner && !self.in_share(node_id) {
            Offer::Later
        } else {
            Offer::Update
        }
    }
}
/// Who asks for the update. The owner's wish skips the share and the switch,
/// never a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    Itself { auto_update: bool },
    Owner,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Update,
    Newest,
    TurnedOff,
    /// The release stops the very build it names.
    Stopped,
    /// This computer went back from that build before.
    FailedHere,
    /// The build in use has not proven itself yet.
    StillTrying,
    /// Not in the share yet.
    Later,
}

/// The builds on this computer. The platform stores this value in one step
/// (write, flush, rename) BEFORE it moves the program in use, so a power cut at
/// any point leaves a state that `start` can answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Builds {
    /// The build that must run now.
    pub current: String,
    /// The build to go back to.
    pub before: Option<String>,
    /// Some(n): the current build has not proven itself; n starts so far.
    pub trying: Option<u32>,
    /// Builds this computer went back from, newest last.
    pub bad: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// Run the current build.
    Run,
    /// Two starts without a word: this build was put back. Store, switch, run it.
    WentBack(String),
}
/// A new build gets this many starts to say "good".
const STARTS: u32 = 2;
const KEEP_BAD: usize = 16;
impl Builds {
    pub fn first(build: &str) -> Option<Self> {
        is_sha256(build).then(|| Self { current: build.into(), before: None, trying: None, bad: Vec::new() })
    }
    /// Only while no unit runs and no result waits to be sent. False: nothing
    /// changed: the current build has not proven itself, or this one is current or
    /// failed here before. A repaired build has another hash.
    /// `way_back`: can this platform put the older build back? Android can not.
    pub fn try_new(&mut self, build: &str, way_back: bool) -> bool {
        if self.trying.is_some() || self.current == build || self.bad.iter().any(|b| b == build) || !is_sha256(build) {
            return false;
        }
        let old = std::mem::replace(&mut self.current, build.into());
        // Never back to a build that failed here.
        self.before = (way_back && !self.bad.contains(&old)).then_some(old);
        self.trying = Some(0);
        true
    }
    /// At every start of the node, by the part that is NOT the new build where
    /// the platform can do that. Store the value before running.
    pub fn start(&mut self) -> Start {
        match self.trying {
            None => Start::Run,
            Some(n) if n < STARTS => {
                self.trying = Some(n + 1);
                Start::Run
            }
            Some(_) => self.failed().map_or(Start::Run, Start::WentBack),
        }
    }
    /// The new build checked its files, opened the key, read the records and
    /// got one answer from the Hub.
    pub fn good(&mut self) {
        self.trying = None;
    }
    /// The build is right, only the Hub was not reached: this start does not count.
    pub fn no_network(&mut self) {
        self.trying = self.trying.map(|n| n.saturating_sub(1));
    }
    /// A wrong file, key or record, or a failed local qualification. Returns the
    /// build that is current again. None: there is none to go back to. Then the
    /// build stays, is marked bad and does no work; the next release repairs it.
    pub fn failed(&mut self) -> Option<String> {
        self.trying = None;
        let bad = self.current.clone();
        self.bad.retain(|b| *b != bad);
        self.bad.push(bad);
        if self.bad.len() > KEEP_BAD {
            self.bad.remove(0);
        }
        self.current = self.before.take()?;
        Some(self.current.clone())
    }
    /// May the current build take work? Not after it failed here.
    pub fn works(&self) -> bool {
        !self.bad.contains(&self.current)
    }
}
