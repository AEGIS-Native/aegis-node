// NE9 Mac Terminal Node: bounded, read-only host CPU observation.
// Not a grant, worker proof, scheduler or prediction of future capacity.
import Foundation
#if os(macOS)
import Darwin
#endif

struct MacIdleCPU {
    static let jsonMax: UInt64 = 9_007_199_254_740_991
    struct Sample {
        let ticks: [UInt32] // user, system, idle, nice (Darwin CPU_STATE_*)
        let hz: UInt64
        let cores: UInt64
        let wallMs: UInt64
        let monoNs: UInt64
    }
    struct Observation {
        let observedAtMs: UInt64
        let validUntilMs: UInt64
        let idleCPUUs: UInt64
    }
    // The 1.5s target is elapsed monotonic time, not 15 sleeps PLUS
    // protected policy, safety and Keychain read latency. Preserve the
    // original 2s observation limit and <=100ms sleep between safety checks.
    static func samplingDelayNs(from start: UInt64, at now: UInt64) -> UInt64? {
        guard now >= start else { return nil }
        let elapsed = now - start
        guard elapsed < 2_000_000_000 else { return nil }
        if elapsed >= 1_500_000_000 { return 0 }
        return min(100_000_000, 1_500_000_000 - elapsed)
    }
    static func project(_ a: Sample, _ b: Sample) -> Observation? {
        guard a.ticks.count == 4, b.ticks.count == 4,
              a.hz == b.hz, (1...10_000).contains(a.hz),
              a.cores == b.cores, (1...1024).contains(a.cores),
              a.wallMs > 0, b.wallMs >= a.wallMs, b.wallMs <= jsonMax - 1000,
              b.monoNs > a.monoNs else { return nil }
        let elapsedMs = (b.monoNs - a.monoNs) / 1_000_000
        let wallDelta = b.wallMs - a.wallMs
        guard (100...2000).contains(elapsedMs),
              max(elapsedMs, wallDelta) - min(elapsedMs, wallDelta) <= 100 else { return nil }
        // Refuse wrap/reset; never infer a delta across a counter regression.
        var delta: [UInt64] = []
        for (old, new) in zip(a.ticks, b.ticks) {
            guard new >= old else { return nil }
            delta.append(UInt64(new - old))
        }
        let total = delta.reduce(0, +)
        // Physical upper bound plus one tick per state/core for quantization.
        let maxTicks = a.cores * (elapsedMs * a.hz / 1000 + 4)
        guard total > 0, total <= maxTicks else { return nil }
        // Conservative counter quantization: discard one idle tick/core.
        let idleTicks = delta[2] > a.cores ? delta[2] - a.cores : 0
        let idle = min(idleTicks * 1_000_000 / a.hz, elapsedMs * 1000 * a.cores)
        guard idle > 0, idle <= jsonMax else { return nil }
        return Observation(observedAtMs: b.wallMs, validUntilMs: b.wallMs + 1000, idleCPUUs: idle)
    }
#if os(macOS)
    private static func sample() -> Sample? {
        var info = host_cpu_load_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<host_cpu_load_info_data_t>.size / MemoryLayout<integer_t>.size)
        let expected = count
        let host = mach_host_self()
        defer { mach_port_deallocate(mach_task_self_, host) }
        let rc = withUnsafeMutablePointer(to: &info) { p in
            p.withMemoryRebound(to: integer_t.self, capacity: Int(expected)) {
                host_statistics(host, HOST_CPU_LOAD_INFO, $0, &count)
            }
        }
        let hz = sysconf(_SC_CLK_TCK)
        let cores = ProcessInfo.processInfo.activeProcessorCount
        let now = Date().timeIntervalSince1970 * 1000
        guard rc == KERN_SUCCESS, count == expected, hz > 0, cores > 0,
              now.isFinite, now >= 1, now < Double(jsonMax - 1000) else { return nil }
        // XNU HOST_CPU_LOAD_INFO reports scheduler clock ticks; reject an
        // unexpected rate using the physical interval bound in project().
        let t = info.cpu_ticks
        return Sample(ticks: [t.0, t.1, t.2, t.3], hz: UInt64(hz), cores: UInt64(cores),
                      wallMs: UInt64(now), monoNs: DispatchTime.now().uptimeNanoseconds)
    }
    // One caller-triggered 1.5s observation only. No persistent timer.
    static func observe(safe: () -> Bool) -> Observation? {
        guard safe() else { return nil }
        guard let a = sample() else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_IDLE_CPU_FIRST_SAMPLE_UNAVAILABLE")
#endif
            return nil
        }
        while true {
            guard let delay = samplingDelayNs(from: a.monoNs, at: DispatchTime.now().uptimeNanoseconds) else {
#if AEGIS_MAC_BETA_TEST
                print("BETA_DIAG_IDLE_CPU_PROJECTION_DENIED")
#endif
                return nil
            }
            if delay == 0 {
                // Recheck before sampling even if the initial kernel read
                // or scheduler delay already consumed the target window.
                guard safe() else { return nil }
                break
            }
            Thread.sleep(forTimeInterval: Double(delay) / 1_000_000_000)
            guard safe() else { return nil }
        }
        guard let b = sample() else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_IDLE_CPU_SECOND_SAMPLE_UNAVAILABLE")
#endif
            return nil
        }
        guard safe() else { return nil }
        let result = project(a, b)
#if AEGIS_MAC_BETA_TEST
        if result == nil { print("BETA_DIAG_IDLE_CPU_PROJECTION_DENIED") }
#endif
        return result
    }
#endif
}
