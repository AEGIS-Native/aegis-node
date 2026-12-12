@main struct MacResourceSafetyCheck {
    static func main() {
        typealias R = MacResourceSafety
        let p = R.Policy(requireAC: true, minBatteryPercent: 30, minFreeBytes: 100, allowLowPower: false)
        func s(_ power: R.Power = .ac, _ battery: UInt64? = 60, _ free: UInt64 = 100,
               _ thermal: Bool = true, _ low: Bool = false, _ time: UInt64 = 1000) -> R.Sample {
            .init(power: power, batteryPercent: battery, freeBytes: free, thermalSafe: thermal,
                  lowPower: low, observedAtMs: time)
        }
        precondition(R.permits(s(), p, nowMs: 1000))
        precondition(R.permits(s(.ac, nil), p, nowMs: 1000))
        precondition(!R.permits(s(.battery), p, nowMs: 1000))
        precondition(!R.permits(s(.ac, 29), p, nowMs: 1000))
        precondition(!R.permits(s(.ac, 101), p, nowMs: 1000))
        precondition(!R.permits(s(.ac, 60, 99), p, nowMs: 1000))
        precondition(!R.permits(s(.ac, 60, 100, false), p, nowMs: 1000))
        precondition(!R.permits(s(.ac, 60, 100, true, true), p, nowMs: 1000))
        precondition(!R.permits(s(), p, nowMs: 2000))
        precondition(!R.permits(s(), p, nowMs: 999))
        precondition(R.conservativeFreeBytes(free: 10, speculative: 2, pageSize: 4096, physicalBytes: 65536) == 32768)
        precondition(R.conservativeFreeBytes(free: 1, speculative: 2, pageSize: 4096, physicalBytes: 65536) == nil)
        precondition(R.conservativeFreeBytes(free: UInt64.max, speculative: 0, pageSize: 4096, physicalBytes: UInt64.max) == nil)
        precondition(R.conservativeFreeBytes(free: 10, speculative: 0, pageSize: 4096, physicalBytes: 4096) == nil)
        // The earliest component is the freshness anchor; late thermal
        // measurements may not extend the power/memory evidence lifetime.
        precondition(R.collectionTimestamp(startMs: 1000, thermalMs: 1200, endMs: 1300, elapsedNs: 300_000_000) == 1000)
        precondition(!R.permits(s(.ac, 60, 100, true, false, 1000), p, nowMs: 2000))
        precondition(R.collectionTimestamp(startMs: 1000, thermalMs: 999, endMs: 1300, elapsedNs: 300_000_000) == nil)
        precondition(R.collectionTimestamp(startMs: 1000, thermalMs: 1301, endMs: 1300, elapsedNs: 300_000_000) == nil)
        precondition(R.collectionTimestamp(startMs: 1000, thermalMs: 1200, endMs: 1500, elapsedNs: 500_000_000) == nil)
        precondition(R.collectionTimestamp(startMs: 1000, thermalMs: 1100, endMs: 1401, elapsedNs: 300_000_000) == nil)
        precondition(R.collectionTimestamp(startMs: 1000, thermalMs: 1100, endMs: 1199, elapsedNs: 300_000_000) == nil)
        precondition(R.collectionTimestamp(startMs: 0, thermalMs: 1, endMs: 2, elapsedNs: 2_000_000) == nil)
        // A stop or protected policy change during collection is not
        // permission to return a positive safety envelope.
        var reads = 0
        precondition(R.checkedCurrentSample(authority: { reads += 1; return p },
            collect: { s() }, clock: { 1100 }) != nil && reads == 2)
        reads = 0
        precondition(R.checkedCurrentSample(authority: { reads += 1; return reads == 1 ? p : nil },
            collect: { s() }, clock: { 1100 }) == nil && reads == 2)
        let changed = R.Policy(requireAC: true, minBatteryPercent: 30, minFreeBytes: 200, allowLowPower: false)
        reads = 0
        precondition(R.checkedCurrentSample(authority: { reads += 1; return reads == 1 ? p : changed },
            collect: { s() }, clock: { 1100 }) == nil)
        var collected = false
        precondition(R.checkedCurrentSample(authority: { nil },
            collect: { collected = true; return s() }, clock: { 1100 }) == nil && !collected)
        precondition(R.checkedCurrentSample(authority: { p }, collect: { s() }, clock: { 2000 }) == nil)
        precondition(R.checkedCurrentSample(authority: { p }, collect: { s() }, clock: { nil }) == nil)
        print("Mac resource safety: 28/28 PASS (portable fixtures, not macOS runtime)")
    }
}
