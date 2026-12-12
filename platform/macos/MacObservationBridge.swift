// Local Mac OS -> existing Rust static-library observation bridge.
// No mission call, key access, background service or worker proof.
import Foundation
import AEGISNodeNative

@available(macOS 12.0, *)
struct MacObservationBridge {
    struct Observation {
        let idleCPUUs: UInt64
        let freeBytes: UInt64
        let observedAtMs: UInt64
        let validUntilMs: UInt64
    }
    private static func wallMs() -> UInt64? {
        let t = Date().timeIntervalSince1970 * 1000
        guard t.isFinite, t >= 1, t < Double(MacIdleCPU.jsonMax - 1000) else { return nil }
        return UInt64(t)
    }
    // Existing owner host supplies live lifecycle and consent gates.
    // Unknown or false denies. Never invent default permission.
    static func observe(policy: MacResourceSafety.Policy,
                        executionAllowed: () -> Bool?,
                        ownerPriorityClear: () -> Bool?,
                        localStopClear: () -> Bool?) -> Observation? {
        // Closed diagnostic categories only, no values or synthetic evidence.
        func denied(_ reason: String) -> Bool {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_OBSERVATION_" + reason)
#endif
            return false
        }
        func lifecycleClear() -> Bool {
            guard executionAllowed() == true else { return denied("EXECUTION_NOT_CLEAR") }
            guard ownerPriorityClear() == true else { return denied("OWNER_PRIORITY_NOT_CLEAR") }
            guard localStopClear() == true else { return denied("LOCAL_STOP_NOT_CLEAR") }
            return true
        }
        func safe() -> Bool {
            guard lifecycleClear() else { return false }
            guard let s = MacResourceSafety.observe() else { return denied("SAFETY_SAMPLE_UNAVAILABLE") }
            guard let now = wallMs() else { return denied("CLOCK_UNAVAILABLE") }
            return MacResourceSafety.permits(s, policy, nowMs: now)
        }
        guard let cpu = MacIdleCPU.observe(safe: safe) else {
            _ = denied("IDLE_CPU_UNAVAILABLE")
            return nil
        }
        guard let s = MacResourceSafety.observe() else {
            _ = denied("FINAL_SAFETY_SAMPLE_UNAVAILABLE"); return nil
        }
        guard lifecycleClear() else { return nil }
        // Protected lifecycle reads may consume the remaining sample TTL.
        // Use the actual projection time, not the earlier callback time.
        guard let now = wallMs() else { _ = denied("FINAL_CLOCK_UNAVAILABLE"); return nil }
        guard MacResourceSafety.permits(s, policy, nowMs: now) else { return nil }
        guard s.observedAtMs < MacIdleCPU.jsonMax - 1000 else {
            _ = denied("FINAL_TIMESTAMP_RANGE"); return nil
        }
        let until = s.observedAtMs + 1000
#if AEGIS_MAC_BETA_TEST
        print("BETA_DIAG_OBSERVATION_PROJECT_BEGIN")
#endif
        let idle = aegis_node_macos_observation_v1(cpu.idleCPUUs, cpu.observedAtMs, cpu.validUntilMs,
            s.freeBytes, policy.minFreeBytes, s.observedAtMs, until, 15, now)
        guard idle != 0 else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_OBSERVATION_PROJECT_DENIED")
#endif
            return nil
        }
        return Observation(idleCPUUs: idle, freeBytes: s.freeBytes,
            observedAtMs: min(cpu.observedAtMs, s.observedAtMs),
            validUntilMs: min(cpu.validUntilMs, until))
    }
}
