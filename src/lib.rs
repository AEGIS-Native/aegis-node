//! Local execution lifecycle. This module is not an authentication authority.
//! An authenticated adapter must provide current scope, resource caps and time.
pub mod admission;
pub mod storage_policy;
pub mod storage_writer;
#[cfg(any(windows, test))]
pub mod windows_observation;
pub mod hub_binding;
pub mod device;
pub mod worker_contract;
#[cfg(any(windows, test))]
mod windows_job;
#[cfg(unix)]
pub mod supervisor;
#[cfg(unix)]
pub mod cpu_supervisor;
#[cfg(unix)]
pub mod connect_transport;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub mission: String,
    pub agent: String,
    pub node: String,
    pub lease: String,
    pub epoch: u64,
    pub expires_at_ms: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget { pub compute_units: u64, pub ai_tokens: u64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase { Ready, Running, Candidate, Revoked }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny { InvalidScope, Stale, Expired, Replay, Busy, Revoked, Budget, InvalidResult }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt { pub scope: Scope, pub id: u64, pub reservation: Budget }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub attempt: Attempt,
    /// Original admitted Hub revision; None for legacy local-only execution.
    pub policy_revision: Option<u64>,
    /// Executor-supplied digest, not proof of correctness or accepted contribution.
    pub artifact_sha256: [u8; 32],
}
/// Single-owner, in-memory lifecycle for one authorized lease. Persistence,
/// actual worker cancellation and authenticated grants are adapter responsibilities.
#[derive(Debug)]
pub struct Core {
    scope: Scope,
    remaining: Budget,
    last_id: u64,
    active: Option<Attempt>,
    active_revision: Option<u64>,
    candidate: Option<Candidate>,
    // Trusted runtime's post-reap completion observation, not award proof.
    // Legacy persisted candidates have no such observation.
    candidate_completed_at_ms: Option<u64>,
    phase: Phase,
}
impl Core {
    pub fn new(scope: Scope, budget: Budget) -> Result<Self, Deny> {
        if [&scope.mission, &scope.agent, &scope.node, &scope.lease]
            .iter().any(|s| s.is_empty() || s.len() > 256)
            || scope.epoch == 0 || scope.expires_at_ms == 0 {
            return Err(Deny::InvalidScope);
        }
        Ok(Self { scope, remaining: budget, last_id: 0, active: None, active_revision: None, candidate: None, candidate_completed_at_ms: None, phase: Phase::Ready })
    }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn remaining(&self) -> Budget { self.remaining }
    /// Reserve before execution; no refund of an uncertain reservation.
    /// A recoverable supervisor must persist admission before spawning.
    pub fn begin(&mut self, req: Attempt, now_ms: u64) -> Result<(), Deny> {
        if self.phase == Phase::Revoked { return Err(Deny::Revoked); }
        if req.scope != self.scope { return Err(Deny::Stale); }
        if now_ms >= self.scope.expires_at_ms { return Err(Deny::Expired); }
        if req.id == 0 || req.id <= self.last_id || self.phase == Phase::Candidate {
            return Err(Deny::Replay);
        }
        if self.phase == Phase::Running { return Err(Deny::Busy); }
        let b = req.reservation;
        if (b.compute_units == 0 && b.ai_tokens == 0)
            || b.compute_units > self.remaining.compute_units
            || b.ai_tokens > self.remaining.ai_tokens { return Err(Deny::Budget); }
        self.remaining.compute_units -= b.compute_units;
        self.remaining.ai_tokens -= b.ai_tokens;
        self.last_id = req.id;
        self.active = Some(req);
        self.active_revision = None;
        self.phase = Phase::Running;
        Ok(())
    }
    /// Produces only a candidate for Hub verification, never credit or reward.
    pub fn finish(&mut self, attempt: &Attempt, artifact_sha256: [u8; 32], now_ms: u64)
        -> Result<Candidate, Deny> {
        if self.phase == Phase::Revoked { return Err(Deny::Revoked); }
        if attempt.scope != self.scope { return Err(Deny::Stale); }
        if now_ms >= self.scope.expires_at_ms { return Err(Deny::Expired); }
        if self.phase == Phase::Candidate { return Err(Deny::Replay); }
        if self.active.as_ref() != Some(attempt) { return Err(Deny::Stale); }
        if artifact_sha256 == [0; 32] { return Err(Deny::InvalidResult); }
        self.active = None;
        self.phase = Phase::Candidate;
        let candidate=Candidate { attempt: attempt.clone(), policy_revision:self.active_revision.take(), artifact_sha256 };
        self.candidate=Some(candidate.clone());
        self.candidate_completed_at_ms=(now_ms>0).then_some(now_ms);
        Ok(candidate)
    }
    /// A reviewer asked for a REVISE: the author fixes its own submission on the SAME held lease. Only the exact candidate this lease
    /// returned, while the scope is unexpired, reopens it: phase Ready, candidate and active cleared. The last id is kept (the next attempt
    /// must be last_id+1; the old id stays a Replay) and the remaining budget is kept (the next begin() charges like any attempt; no refund).
    /// Never from Running, Ready or Revoked, and never for another or stale candidate.
    pub fn reopen_for_revision(&mut self, returned: &Candidate, now_ms: u64) -> Result<(), Deny> {
        if self.phase == Phase::Revoked { return Err(Deny::Revoked); }
        if now_ms >= self.scope.expires_at_ms { return Err(Deny::Expired); }
        if self.phase != Phase::Candidate || self.candidate.as_ref() != Some(returned) { return Err(Deny::Stale); }
        self.candidate = None;
        self.candidate_completed_at_ms = None;
        self.active = None;
        self.active_revision = None;
        self.phase = Phase::Ready;
        Ok(())
    }
    /// True only for the exact attempt this lease already began and then
    /// provably stopped: same full scope, the retained last id, phase Ready
    /// (begin() is the only way last_id advances; interrupted() the only way
    /// back to Ready; a candidate or revocation never matches). No debit, no launch.
    pub fn interrupted_attempt(&self, attempt: &Attempt) -> bool {
        self.phase == Phase::Ready && attempt.scope == self.scope && attempt.id != 0 && attempt.id == self.last_id
    }
    /// Call only after the supervisor has stopped/reaped the worker.
    pub fn interrupted(&mut self, attempt: &Attempt) -> Result<(), Deny> {
        if self.phase == Phase::Revoked { return Err(Deny::Revoked); }
        if self.active.as_ref() != Some(attempt) { return Err(Deny::Stale); }
        self.active = None;
        self.active_revision = None;
        self.phase = Phase::Ready;
        Ok(())
    }
    /// Local deny state. Supervisor must cancel live work; Hub independently
    /// enforces revocation at submission, including already returned candidates.
    pub fn revoke(&mut self) {
        self.active = None;
        self.active_revision = None;
        self.candidate = None;
        self.candidate_completed_at_ms = None;
        self.phase = Phase::Revoked;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope { mission: "mission-1".into(), agent: "agent-1".into(),
            node: "node-1".into(), lease: "lease-1".into(), epoch: 1, expires_at_ms: 100 }
    }
    fn budget() -> Budget { Budget { compute_units: 100, ai_tokens: 20 } }
    fn req(id: u64) -> Attempt {
        Attempt { scope: scope(), id, reservation: Budget { compute_units: 30, ai_tokens: 10 } }
    }
    fn core() -> Core { Core::new(scope(), budget()).unwrap() }
    #[test] fn invalid_scope() {
        let mut s = scope(); s.node.clear();
        assert!(matches!(Core::new(s, budget()), Err(Deny::InvalidScope)));
    }
    #[test] fn wrong_scope_no_charge() {
        let mut c = core();
        for i in 0..5 {
            let mut r = req(1);
            match i { 0 => r.scope.lease.push('x'), 1 => r.scope.agent.push('x'),
                2 => r.scope.node.push('x'), 3 => r.scope.epoch += 1,
                _ => r.scope.mission.push('x') }
            assert_eq!(c.begin(r, 1), Err(Deny::Stale));
        }
        assert_eq!(c.remaining(), budget()); assert_eq!(c.phase(), Phase::Ready);
    }
    #[test] fn expired_and_zero_attempt() {
        let mut c = core();
        assert_eq!(c.begin(req(1), 100), Err(Deny::Expired));
        assert_eq!(c.begin(req(0), 1), Err(Deny::Replay));
        assert_eq!(c.remaining(), budget());
    }
    #[test] fn reopen_for_revision_exact_candidate_only() {
        let mut c = core(); let r = req(1); c.begin(r.clone(), 1).unwrap();
        let cand = c.finish(&r, [1; 32], 2).unwrap();
        let rem = c.remaining();
        let mut other = cand.clone(); other.artifact_sha256 = [2; 32];
        assert_eq!(c.reopen_for_revision(&other, 3), Err(Deny::Stale), "another candidate");
        let mut stale = cand.clone(); stale.attempt.id = 7;
        assert_eq!(c.reopen_for_revision(&stale, 3), Err(Deny::Stale));
        assert_eq!(c.phase(), Phase::Candidate);
        assert_eq!(c.reopen_for_revision(&cand, 100), Err(Deny::Expired), "expired scope");
        assert_eq!(c.phase(), Phase::Candidate);
        c.reopen_for_revision(&cand, 3).unwrap();
        assert_eq!(c.phase(), Phase::Ready);
        assert_eq!(c.remaining(), rem, "no refund and no extra charge");
        assert_eq!(c.reopen_for_revision(&cand, 4), Err(Deny::Stale), "a second reopen of the same candidate: Ready is refused");
        assert_eq!(c.begin(req(1), 4), Err(Deny::Replay), "id == last_id stays a Replay");
        c.begin(req(2), 4).unwrap();
        assert_eq!(c.phase(), Phase::Running);
        assert_eq!(c.reopen_for_revision(&cand, 5), Err(Deny::Stale), "Running is refused");
        assert!(c.remaining().compute_units < rem.compute_units, "the revision attempt is charged like any attempt");
    }
    #[test] fn reopen_for_revision_refused_when_revoked() {
        let mut c = core(); let r = req(1); c.begin(r.clone(), 1).unwrap();
        let cand = c.finish(&r, [1; 32], 2).unwrap();
        c.revoke();
        assert_eq!(c.reopen_for_revision(&cand, 3), Err(Deny::Revoked));
        assert_eq!(c.phase(), Phase::Revoked);
    }
    #[test] fn separate_budget_caps() {
        let mut c = core();
        let mut r = req(1); r.reservation.compute_units = 101;
        assert_eq!(c.begin(r, 1), Err(Deny::Budget));
        let mut r = req(1); r.reservation.ai_tokens = 21;
        assert_eq!(c.begin(r, 1), Err(Deny::Budget));
        let mut r = req(1); r.reservation = Budget { compute_units: 0, ai_tokens: 0 };
        assert_eq!(c.begin(r, 1), Err(Deny::Budget));
        assert_eq!(c.remaining(), budget());
    }
    #[test] fn duplicate_and_parallel() {
        let mut c = core(); c.begin(req(1), 1).unwrap();
        assert_eq!(c.remaining(), Budget { compute_units: 70, ai_tokens: 10 });
        assert_eq!(c.begin(req(1), 2), Err(Deny::Replay));
        assert_eq!(c.begin(req(2), 2), Err(Deny::Busy));
    }
    #[test] fn candidate_not_reward() {
        let mut c = core(); let r = req(1); c.begin(r.clone(), 1).unwrap();
        assert_eq!(c.finish(&r, [0; 32], 2), Err(Deny::InvalidResult));
        assert_eq!(c.finish(&r, [1; 32], 2).unwrap().attempt, r);
        assert_eq!(c.phase(), Phase::Candidate);
        assert_eq!(c.finish(&r, [1; 32], 3), Err(Deny::Replay));
        assert_eq!(c.begin(req(2), 3), Err(Deny::Replay));
    }
    #[test] fn expired_and_stale_result() {
        let mut c = core(); c.begin(req(1), 1).unwrap();
        assert_eq!(c.finish(&req(2), [1; 32], 2), Err(Deny::Stale));
        assert_eq!(c.finish(&req(1), [1; 32], 100), Err(Deny::Expired));
    }
    #[test] fn interrupted_retry_without_refund() {
        let mut c = core(); c.begin(req(1), 1).unwrap();
        c.interrupted(&req(1)).unwrap();
        assert_eq!(c.remaining(), Budget { compute_units: 70, ai_tokens: 10 });
        assert_eq!(c.begin(req(1), 2), Err(Deny::Replay));
        c.begin(req(2), 2).unwrap();
        assert_eq!(c.finish(&req(1), [1; 32], 3), Err(Deny::Stale));
        assert_eq!(c.remaining(), Budget { compute_units: 40, ai_tokens: 0 });
    }
    #[test] fn revoked_late_completion_and_launch() {
        let mut c = core(); c.begin(req(1), 1).unwrap(); c.revoke();
        assert_eq!(c.finish(&req(1), [1; 32], 2), Err(Deny::Revoked));
        assert_eq!(c.interrupted(&req(1)), Err(Deny::Revoked));
        assert_eq!(c.begin(req(2), 2), Err(Deny::Revoked));
        assert_eq!(c.phase(), Phase::Revoked);
    }
}
