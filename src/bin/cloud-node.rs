//! One local owner-authorized Spot build. The trusted host owns the pipes,
//! admission directory, executor, payload hash and verification of outputs.
//! No cloud credentials, command text or workload bytes enter this protocol.
use aegis_node_core::{Attempt, Budget, Core, Scope};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)
}

fn digest(s: &str) -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("digest length"));
    }
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(io::Error::other)?;
    }
    if bytes == [0; 32] {
        return Err(io::Error::other("empty digest"));
    }
    Ok(bytes)
}

fn denied(e: aegis_node_core::Deny) -> io::Error {
    io::Error::other(format!("{e:?}"))
}

fn serve(
    args: &[String],
    input: impl Read + Send + 'static,
    mut output: impl Write,
) -> io::Result<()> {
    let [directory, run, payload, ttl] = args else {
        return Err(io::Error::other(
            "expected directory run payload_sha256 ttl_ms",
        ));
    };
    if !run.starts_with("gb-")
        || run.len() <= 3
        || run.len() > 128
        || !run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(io::Error::other("invalid run"));
    }
    digest(payload)?;
    let start = now()?;
    let expires_at_ms = start
        .checked_add(ttl.parse().map_err(io::Error::other)?)
        .ok_or_else(|| io::Error::other("expiry overflow"))?;
    let scope = Scope {
        mission: payload.clone(),
        agent: "gcpbuild".into(),
        node: run.clone(),
        lease: run.clone(),
        epoch: 1,
        expires_at_ms,
    };
    let reservation = Budget {
        compute_units: 1,
        ai_tokens: 0,
    };
    let mut core = Core::new(scope.clone(), reservation).map_err(denied)?;
    let attempt = Attempt {
        scope,
        id: 1,
        reservation,
    };
    core.begin(attempt.clone(), start).map_err(denied)?;
    // Exclusive create is the cross-process replay fence. Even an empty or
    // torn record means uncertain execution. Never unlock on error or EOF.
    let dir = Path::new(directory);
    let handle = File::open(dir)?;
    #[cfg(target_os = "linux")]
    let dir = {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let meta = handle.metadata()?;
        let named = dir.symlink_metadata()?;
        if !named.is_dir()
            || named.ino() != meta.ino()
            || named.dev() != meta.dev()
            || meta.mode() & 0o077 != 0
            || meta.uid() != std::fs::metadata("/proc/self")?.uid()
        {
            return Err(io::Error::other("private owned directory required"));
        }
        std::path::PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()))
    };
    #[cfg(not(target_os = "linux"))]
    return Err(io::Error::other("Linux host required"));
    let mut record = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(run))?;
    writeln!(record, "reserved {run} {payload} {expires_at_ms}")?;
    record.sync_all()?;
    handle.sync_all()?;
    if now()? >= expires_at_ms {
        return Err(io::Error::other("expired before launch"));
    }
    writeln!(output, "READY {run} {payload}")?;
    output.flush()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = io::BufReader::new(input.take(512))
            .read_line(&mut line)
            .map(|_| line);
        let _ = tx.send(result);
    });
    let remaining = expires_at_ms.saturating_sub(now()?);
    let line = rx
        .recv_timeout(std::time::Duration::from_millis(remaining))
        .map_err(io::Error::other)??;
    let result = (|| {
        let hash = line
            .strip_prefix(&format!("PASS {run} {payload} disposal=PASS "))
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or_else(|| io::Error::other("missing verified result"))?;
        core.finish(&attempt, digest(hash)?, now()?)
            .map_err(denied)?;
        Ok::<_, io::Error>(hash)
    })();
    match result {
        Ok(hash) => writeln!(record, "candidate {hash}")?,
        Err(e) => {
            writeln!(record, "uncertain")?;
            record.sync_all()?;
            return Err(e);
        }
    }
    record.sync_all()
}

fn main() -> io::Result<()> {
    serve(
        &std::env::args().skip(1).collect::<Vec<_>>(),
        io::stdin(),
        io::stdout().lock(),
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn one_launch_even_after_lost_reply() {
        let dir = std::env::temp_dir().join(format!(
            "cloud-node-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let hash = "a".repeat(64);
        let mut args = [
            dir.display().to_string(),
            "gb-test".into(),
            hash.clone(),
            "60000".into(),
        ];
        let pass = format!("PASS gb-test {hash} disposal=PASS {hash}\n");
        let mut out = Vec::new();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(serve(&args, io::empty(), &mut out).is_err());
        assert!(out.is_empty());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(serve(
            &args,
            std::io::Cursor::new(pass.as_bytes().to_vec()),
            &mut out
        )
        .is_ok());
        assert_eq!(out, format!("READY gb-test {hash}\n").as_bytes());
        assert!(std::fs::read_to_string(dir.join("gb-test"))
            .unwrap()
            .ends_with(&format!("candidate {hash}\n")));
        for (i, bad) in [
            String::new(),
            pass.replace("gb-test", "gb-other"),
            pass.replace("disposal=PASS", "disposal=FAIL"),
            pass.replacen(&hash, &"b".repeat(64), 1),
            pass.replace(&hash, "bad"),
        ]
        .iter()
        .enumerate()
        {
            args[1] = format!("gb-{i}");
            out.clear();
            assert!(serve(
                &args,
                std::io::Cursor::new(bad.as_bytes().to_vec()),
                &mut out
            )
            .is_err());
            assert!(!out.is_empty());
            assert!(std::fs::read_to_string(dir.join(&args[1]))
                .unwrap()
                .ends_with("uncertain\n"));
            out.clear();
            assert!(serve(
                &args,
                std::io::Cursor::new(pass.as_bytes().to_vec()),
                &mut out
            )
            .is_err());
            assert!(out.is_empty());
        }
        args[1] = "gb-expired".into();
        args[3] = "0".into();
        assert!(serve(
            &args,
            std::io::Cursor::new(pass.as_bytes().to_vec()),
            &mut out
        )
        .is_err());
        assert!(out.is_empty());
        let (reader, _held) = std::os::unix::net::UnixStream::pair().unwrap();
        args[1] = "gb-held".into();
        args[3] = "100".into();
        assert!(serve(&args, reader, &mut out).is_err());
        assert!(!out.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
