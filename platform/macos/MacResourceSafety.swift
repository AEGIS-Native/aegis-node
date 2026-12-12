// Read-only Mac Terminal Node safety observations. Never grants work.
import Foundation
#if os(macOS)
import Darwin
import IOKit.ps
#endif

struct MacResourceSafety {
    enum Power { case ac, battery }
    struct Sample {
        let power: Power
        let batteryPercent: UInt64?
        let freeBytes: UInt64
        let thermalSafe: Bool
        let lowPower: Bool
        let observedAtMs: UInt64
    }
    struct Policy: Equatable {
        let requireAC: Bool
        let minBatteryPercent: UInt64
        let minFreeBytes: UInt64
        let allowLowPower: Bool
    }
    // The composite sample expires from the earliest collection time,
    // never from the later thermal read. Refuse clock rollback or drift.
    static func collectionTimestamp(startMs: UInt64, thermalMs: UInt64,
                                    endMs: UInt64, elapsedNs: UInt64) -> UInt64? {
        guard startMs > 0, startMs <= thermalMs, thermalMs <= endMs,
              endMs <= 9_007_199_254_740_991 - 1000,
              elapsedNs < 500_000_000 else { return nil }
        let elapsedMs = elapsedNs / 1_000_000
        let wallDelta = endMs - startMs
        guard max(elapsedMs, wallDelta) - min(elapsedMs, wallDelta) <= 100 else { return nil }
        return startMs
    }
    // The caller supplies the existing protected policy only while every
    // lifecycle gate is affirmative. A change during collection denies.
    static func checkedCurrentSample(authority: () -> Policy?,
                                     collect: () -> Sample?,
                                     clock: () -> UInt64?) -> Sample? {
        guard let before = authority(), let sample = collect(),
              let after = authority(), before == after,
              let now = clock(), permits(sample, after, nowMs: now) else { return nil }
        return sample
    }
    static func conservativeFreeBytes(free: UInt64, speculative: UInt64,
                                      pageSize: UInt64, physicalBytes: UInt64) -> UInt64? {
        guard free >= speculative, pageSize > 0, physicalBytes > 0 else { return nil }
        let (bytes, overflow) = (free - speculative).multipliedReportingOverflow(by: pageSize)
        return !overflow && bytes <= physicalBytes ? bytes : nil
    }
#if AEGIS_MAC_BETA_TEST
    // Closed classification of the SAME observed sample and approved policy.
    // Never supplies or substitutes a safety observation.
    static func betaDenial(_ s: Sample, _ p: Policy, nowMs: UInt64) -> String? {
        if p.minBatteryPercent > 100 || p.minFreeBytes == 0 { return "POLICY_INVALID" }
        if s.observedAtMs == 0 || nowMs < s.observedAtMs || nowMs - s.observedAtMs >= 1000 { return "SAMPLE_STALE" }
        if !s.thermalSafe { return "THERMAL" }
        if !p.allowLowPower && s.lowPower { return "LOW_POWER" }
        if s.freeBytes < p.minFreeBytes { return "FREE_MEMORY" }
        if p.requireAC && s.power != .ac { return "AC_REQUIRED" }
        if let battery = s.batteryPercent {
            return battery > 100 || battery < p.minBatteryPercent ? "BATTERY" : nil
        }
        return s.power == .ac ? nil : "POWER_UNKNOWN"
    }
#endif
    static func permits(_ s: Sample, _ p: Policy, nowMs: UInt64) -> Bool {
#if AEGIS_MAC_BETA_TEST
        if let denial = betaDenial(s, p, nowMs: nowMs) { print("BETA_DIAG_SAFETY_" + denial) }
#endif
        guard p.minBatteryPercent <= 100, p.minFreeBytes > 0,
              s.observedAtMs > 0, nowMs >= s.observedAtMs,
              nowMs - s.observedAtMs < 1000, s.thermalSafe,
              p.allowLowPower || !s.lowPower,
              s.freeBytes >= p.minFreeBytes else { return false }
        if p.requireAC && s.power != .ac { return false }
        if let battery = s.batteryPercent {
            return battery <= 100 && battery >= p.minBatteryPercent
        }
        return s.power == .ac // Desktop with no reported internal battery.
    }
#if os(macOS)
    private static func power() -> (Power, UInt64?)? {
        guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let source = IOPSGetProvidingPowerSourceType(info)?.takeUnretainedValue(),
              let list = IOPSCopyPowerSourcesList(info)?.takeRetainedValue() as? [CFTypeRef]
        else { return nil }
        let state: Power
        switch source as String {
        case kIOPSACPowerValue: state = .ac
        case kIOPSBatteryPowerValue: state = .battery
        default: return nil // Unknown/UPS not treated as unlimited AC.
        }
        var percent: UInt64?
        for item in list {
            guard let d = IOPSGetPowerSourceDescription(info, item)?.takeUnretainedValue()
                as? [String: Any], let type = d[kIOPSTransportTypeKey] as? String else { return nil }
            if type != kIOPSInternalType { continue }
            guard let cur = d[kIOPSCurrentCapacityKey] as? Int,
                  let max = d[kIOPSMaxCapacityKey] as? Int,
                  max > 0, cur >= 0, cur <= max, max <= 1_000_000_000 else { return nil }
            let n = UInt64(cur) * 100 / UInt64(max)
            percent = min(percent ?? n, n)
        }
        if state == .battery && percent == nil { return nil }
        return (state, percent)
    }
    private static func freeBytes() -> UInt64? {
        let host = mach_host_self()
        defer { mach_port_deallocate(mach_task_self_, host) }
        var page: vm_size_t = 0
        guard host_page_size(host, &page) == KERN_SUCCESS else { return nil }
        var stats = vm_statistics64_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size)
        let expected = count
        let rc = withUnsafeMutablePointer(to: &stats) { p in
            p.withMemoryRebound(to: integer_t.self, capacity: Int(expected)) {
                host_statistics64(host, HOST_VM_INFO64, $0, &count)
            }
        }
        guard rc == KERN_SUCCESS, count == expected else { return nil }
        return conservativeFreeBytes(free: UInt64(stats.free_count),
            speculative: UInt64(stats.speculative_count), pageSize: UInt64(page),
            physicalBytes: ProcessInfo.processInfo.physicalMemory)
    }
    @available(macOS 12.0, *)
    static func observe() -> Sample? {
        let started = DispatchTime.now().uptimeNanoseconds
        let startedWall = Date().timeIntervalSince1970 * 1000
        guard startedWall.isFinite, startedWall >= 1,
              startedWall < 9_007_199_254_740_991 - 1000 else { return nil }
        guard let (source, battery) = power() else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_SAFETY_POWER_SAMPLE_UNAVAILABLE")
#endif
            return nil
        }
        guard let free = freeBytes() else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_SAFETY_MEMORY_SAMPLE_UNAVAILABLE")
#endif
            return nil
        }
        guard let safety = MacPowerSample.read() else {
#if AEGIS_MAC_BETA_TEST
            print("BETA_DIAG_SAFETY_THERMAL_SAMPLE_UNAVAILABLE")
#endif
            return nil
        }
        let endedWall = Date().timeIntervalSince1970 * 1000
        let end = DispatchTime.now().uptimeNanoseconds
        guard endedWall.isFinite, endedWall >= 1,
              endedWall < 9_007_199_254_740_991 - 1000, end >= started,
              let observedAt = collectionTimestamp(startMs: UInt64(startedWall),
                thermalMs: safety.observedAtMs, endMs: UInt64(endedWall),
                elapsedNs: end - started) else { return nil }
        return Sample(power: source, batteryPercent: battery, freeBytes: free,
            thermalSafe: safety.thermalSafe, lowPower: safety.lowPowerMode,
            observedAtMs: observedAt)
    }
#endif
}
