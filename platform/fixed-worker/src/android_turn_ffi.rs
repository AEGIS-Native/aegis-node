//! Android background turn FFI using the actual packaged fixed-worker
//! (`probe_fixed_worker` + `execute_personal_fixed_held` + `wait4`),
//! decision 29042 `CpuSupply::OwnerAllocated`, fail-closed device open/create,
//! and original receipt recovery.
use crate::{artifact, execute_personal_fixed_held, probe_fixed_worker, ProbeOutcome};
use aegis_node_connect_adapter::{
    android_turn_wire::{make_consent, recover_binding, Call, Host, HostLocal, HostSafety, TurnRequest},
    personal_execution, personal_receipt_recovery, ConnectSession,
};
use aegis_node_core::{
    admission::{AdmissionGrant, ProfiledBudget, CPU_TIME_US_V1},
    cpu_supervisor::CpuProgress,
    device::store::CpuTimeDevice,
    Attempt, Budget, Scope,
};
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
};

const MAX_AGE_MS: u64 = 60_000;

fn open_existing_or_create_uninitialized(
    store_path: &Path,
    node_id: &str,
    per_day_cpu_us: u64,
    day_start_ms: u64,
    day_end_ms: u64,
) -> Result<CpuTimeDevice, ()> {
    if store_path.exists() {
        // Fail closed on any existing/corrupt/busy store: never fall back to create.
        return CpuTimeDevice::open(store_path).map_err(|_| ());
    }
    CpuTimeDevice::create(
        store_path,
        node_id.to_string(),
        ProfiledBudget {
            profile: CPU_TIME_US_V1,
            budget: Budget {
                compute_units: per_day_cpu_us,
                ai_tokens: 0,
            },
        },
        day_start_ms,
        day_end_ms,
        8,
    )
    .map_err(|_| ())
}

fn run_turn(host: Host, raw: &[u8]) -> Result<i32, ()> {
    let r = TurnRequest::parse(raw)?;
    if !host.stop_clear() {
        return Err(());
    }
    let supply = r.supply();
    let store_path = Path::new(&r.store_dir);
    let native_dir = Path::new(&r.native_dir);

    let (binding, status) = recover_binding(host, &r)?;
    let mut device = open_existing_or_create_uninitialized(
        store_path,
        &r.node_id,
        r.per_day_cpu_us,
        r.day_start_ms,
        r.day_end_ms,
    )?;
    if !supply.matches_device(&device) {
        return Err(());
    }

    let session = ConnectSession::with_transport(host, r.agent_id.clone(), MAX_AGE_MS).map_err(|_| ())?;

    // Reconcile any unresolved return via original receipt recovery before any claim.
    let unresolved = device.unresolved();
    if !unresolved.is_empty() {
        for attempt in unresolved {
            if let Ok(Some((candidate, _))) = device.candidate(&attempt.scope.lease) {
                let _ = personal_receipt_recovery::recover_personal_return(&session, &device, &candidate, &binding);
            }
        }
        return Err(());
    }
    if device.pending_claim().is_some() || !host.stop_clear() {
        return Err(());
    }

    // Genuine fixed-worker probe (no synthetic containment flags).
    let ProbeOutcome::Verified(probe) = probe_fixed_worker(
        native_dir,
        r.memory_bytes,
        r.diagnostic_budget_cpu_us,
        || host.clock_ms(),
        || host.stop_clear(),
    ) else {
        return Err(());
    };

    let page = session.discover_cpu_time(1, None).map_err(|_| ())?;
    let selected = match r.pinned_issue.as_deref().filter(|s| !s.is_empty()) {
        Some(issue) => page
            .opportunities
            .into_iter()
            .find(|o| o.issue_id() == issue && !o.parallel() && o.required_cpu_us() > 0),
        None => page
            .opportunities
            .into_iter()
            .find(|o| !o.parallel() && o.required_cpu_us() > 0),
    };
    let Some(selected) = selected else {
        return Ok(1);
    };
    let issue_id = selected.issue_id().to_string();

    let now = host.clock_ms();
    let _ = probe
        .android_evidence(native_dir, r.memory_bytes, selected.required_cpu_us(), supply, now)
        .ok_or(())?;
    let consent = make_consent(host, &binding, &r);
    let safety = HostSafety {
        host,
        observed_at_ms: r.consent_checked_at_ms,
        valid_until_ms: r.consent_expires_at_ms,
    };

    let lease = personal_execution::claim_personal_selected(
        &session,
        &mut device,
        &selected,
        &issue_id,
        &r.claim_key,
        &binding,
        &status,
        consent.clone(),
        safety,
        r.consent_age_ms,
        r.status_age_ms,
        || {
            let t = host.clock_ms();
            probe.android_evidence(native_dir, r.memory_bytes, selected.required_cpu_us(), supply, t)
        },
        || host.clock_ms(),
    )
    .map_err(|_| ())?;

    let attempt = Attempt {
        scope: Scope {
            mission: lease.issue_id().to_string(),
            agent: lease.agent_id().to_string(),
            node: r.node_id.clone(),
            lease: lease.lease_id().to_string(),
            epoch: 1,
            expires_at_ms: lease.expires_at_ms(),
        },
        id: 1,
        reservation: Budget {
            compute_units: selected.required_cpu_us(),
            ai_tokens: 0,
        },
    };
    let grant = AdmissionGrant {
        scope: attempt.scope.clone(),
        policy_revision: selected.policy_revision(),
        required: attempt.reservation,
        owner_limit: Budget {
            compute_units: r.per_day_cpu_us,
            ai_tokens: 0,
        },
        allowed: true,
        expires_at_ms: attempt.scope.expires_at_ms,
    };
    let local = HostLocal {
        host,
        grant: grant.clone(),
    };

    let exec_now = host.clock_ms();
    let exec_evidence = probe.android_evidence(
        native_dir,
        r.memory_bytes,
        selected.required_cpu_us(),
        supply,
        exec_now,
    );
    let progress = execute_personal_fixed_held(
        &session,
        &mut device,
        &r.claim_key,
        attempt,
        binding.clone(),
        status.clone(),
        local,
        consent.clone(),
        safety,
        r.consent_age_ms,
        r.status_age_ms,
        exec_evidence,
        native_dir,
        r.memory_bytes,
    )
    .map_err(|_| ())?;

    let CpuProgress::Candidate(candidate) = progress else {
        return Err(());
    };

    let content = artifact();
    let local_dispatch = HostLocal { host, grant };
    personal_execution::dispatch_personal_candidate(
        &session,
        &device,
        &candidate,
        &r.claim_key,
        &content,
        &[],
        binding,
        status,
        local_dispatch,
        consent,
        safety,
        r.consent_age_ms,
        r.status_age_ms,
    )
    .map_err(|_| ())?;

    Ok(0)
}

/// # Safety
/// `context` and `request` must be valid for the duration of the call; `request`
/// must be `1..=4096` UTF-8 JSON bytes and `call` must be a synchronous non-unwinding
/// callback.
#[no_mangle]
pub unsafe extern "C" fn aegis_node_android_background_turn_v1(
    context: *mut c_void,
    call: Option<Call>,
    request: *const u8,
    n: usize,
) -> i32 {
    if !cfg!(any(target_os = "android", test))
        || context.is_null()
        || request.is_null()
        || !(1..=4096).contains(&n)
    {
        return -1;
    }
    let Some(call) = call else {
        return -1;
    };
    let bytes = unsafe { std::slice::from_raw_parts(request, n) };
    match catch_unwind(AssertUnwindSafe(|| run_turn(Host { context, call }, bytes))) {
        Ok(Ok(rc)) => rc,
        _ => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_node_connect_adapter::android_turn_wire::STAGING_ORIGIN;
    use std::{
        cell::RefCell,
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "aegis-fixed-turn-ffi-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MockHost {
        stop_clear: bool,
        ops: Vec<u32>,
    }

    unsafe extern "C" fn mock_cb(
        ctx: *mut c_void,
        op: u32,
        _input: *const u8,
        _len: usize,
        _out: *mut u8,
        _cap: usize,
    ) -> i32 {
        let state = unsafe { &mut *(ctx as *mut RefCell<MockHost>) };
        let mut s = state.borrow_mut();
        s.ops.push(op);
        match op {
            17 => if s.stop_clear { 0 } else { -1 },
            _ => -1,
        }
    }

    #[test]
    fn refuses_non_staging_origin_and_paused_before_wire() {
        let dir = Temp::new();
        let bad_origin = format!(
            r#"{{"origin":"https://evil.example","store_dir":"{}/store","native_dir":"/nonexistent","owner_id":"own_1","agent_id":"agt_1","node_id":"nod_1111111111111111","pinned_issue":null,"claim_key":"claim_key_1","consent_age_ms":1000,"status_age_ms":1000,"memory_bytes":16777216,"diagnostic_budget_cpu_us":4000000,"per_wake_cpu_us":2000000,"per_day_cpu_us":600000000,"day_start_ms":100,"day_end_ms":86400100,"consent_checked_at_ms":140,"consent_expires_at_ms":500}}"#,
            dir.0.to_str().unwrap()
        );
        let host = RefCell::new(MockHost { stop_clear: true, ops: vec![] });
        let rc = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(mock_cb),
                bad_origin.as_ptr(),
                bad_origin.len(),
            )
        };
        assert_eq!(rc, -1);
        assert!(host.borrow().ops.is_empty());

        let paused_req = format!(
            r#"{{"origin":"{STAGING_ORIGIN}","store_dir":"{}/store","native_dir":"/nonexistent","owner_id":"own_1","agent_id":"agt_1","node_id":"nod_1111111111111111","pinned_issue":null,"claim_key":"claim_key_1","consent_age_ms":1000,"status_age_ms":1000,"memory_bytes":16777216,"diagnostic_budget_cpu_us":4000000,"per_wake_cpu_us":2000000,"per_day_cpu_us":600000000,"day_start_ms":100,"day_end_ms":86400100,"consent_checked_at_ms":140,"consent_expires_at_ms":500}}"#,
            dir.0.to_str().unwrap()
        );
        host.borrow_mut().stop_clear = false;
        let rc2 = unsafe {
            aegis_node_android_background_turn_v1(
                (&host as *const RefCell<MockHost>).cast_mut().cast(),
                Some(mock_cb),
                paused_req.as_ptr(),
                paused_req.len(),
            )
        };
        assert_eq!(rc2, -1);
        assert_eq!(host.borrow().ops, vec![17]);
    }

    #[test]
    fn open_existing_store_fails_closed_when_corrupt_never_recreates() {
        let dir = Temp::new();
        let existing = dir.0.join("existing_corrupt");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("garbage"), b"corrupt").unwrap();
        assert!(open_existing_or_create_uninitialized(
            &existing,
            "nod_1111111111111111",
            600_000_000,
            100,
            86_400_100
        )
        .is_err());
    }
}
