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
        func safe() -> Bool {
            guard executionAllowed() == true, ownerPriorityClear() == true,
                  localStopClear() == true, let s = MacResourceSafety.observe(),
                  let now = wallMs() else { return false }
            return MacResourceSafety.permits(s, policy, nowMs: now)
        }
        guard let cpu = MacIdleCPU.observe(safe: safe),
              let s = MacResourceSafety.observe(), let now = wallMs(),
              executionAllowed() == true, ownerPriorityClear() == true, localStopClear() == true,
              MacResourceSafety.permits(s, policy, nowMs: now),
              s.observedAtMs < MacIdleCPU.jsonMax - 1000 else { return nil }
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
