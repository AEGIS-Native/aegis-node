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
        print("Mac resource safety: 14/14 PASS (portable fixtures, not macOS runtime)")
    }
}
