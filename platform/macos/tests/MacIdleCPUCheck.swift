import Foundation
@main struct MacIdleCPUCheck {
    static func main() {
        func s(_ ticks: [UInt32], _ wall: UInt64, _ ns: UInt64, hz: UInt64 = 100, cores: UInt64 = 2) -> MacIdleCPU.Sample {
            .init(ticks: ticks, hz: hz, cores: cores, wallMs: wall, monoNs: ns)
        }
        let a = s([100, 100, 100, 100], 1000, 1_000_000_000)
        let good = s([120, 120, 350, 110], 2500, 2_500_000_000)
        let o = MacIdleCPU.project(a, good)!
        precondition(o.idleCPUUs == 2_480_000 && o.observedAtMs == 2500 && o.validUntilMs == 3500)
        precondition(MacIdleCPU.project(a, s([99, 120, 350, 110], 2500, 2_500_000_000)) == nil)
        precondition(MacIdleCPU.project(a, s([120, 120, 350, 110], 2800, 2_500_000_000)) == nil)
        precondition(MacIdleCPU.project(a, s([120, 120, 350, 110], 2500, 2_500_000_000, hz: 101)) == nil)
        precondition(MacIdleCPU.project(a, s([120, 120, 350, 110], 2500, 2_500_000_000, cores: 3)) == nil)
        precondition(MacIdleCPU.project(a, s([120, 120, 1000, 110], 2500, 2_500_000_000)) == nil)
        precondition(MacIdleCPU.project(a, s([120, 120, 101, 110], 2500, 2_500_000_000)) == nil)
        precondition(MacIdleCPU.project(a, s([100, 100, 100, 100], 2500, 2_500_000_000)) == nil)
        // A protected safety check can take 40ms. The old fifteen fixed
        // sleeps accumulated >=2.1s and failed the unchanged 2s projection.
        let start: UInt64 = 1_000_000_000
        var elapsed = start
        var checks = 0
        while let delay = MacIdleCPU.samplingDelayNs(from: start, at: elapsed), delay > 0 {
            precondition(delay <= 100_000_000)
            elapsed += delay + 40_000_000
            checks += 1
            precondition(checks <= 15)
        }
        precondition(checks < 15 && elapsed-start >= 1_500_000_000 && elapsed-start < 2_000_000_000)
        precondition(MacIdleCPU.samplingDelayNs(from: start, at: elapsed) == 0)
        precondition(MacIdleCPU.samplingDelayNs(from: start, at: start-1) == nil)
        precondition(MacIdleCPU.samplingDelayNs(from: start, at: start+2_000_000_000) == nil)
        print("Mac idle projection: 8/8 PASS; bounded observation scheduling: 4/4 PASS (portable fixtures; not macOS runtime)")
    }
}
