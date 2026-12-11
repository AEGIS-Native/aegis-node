import XCTest
@testable import AEGISNodePlatform

final class MacBetaSequenceTests: XCTestCase {
    private func selection(_ count: Int = 5) -> [String: Any] {
        ["turns": (0..<count).map { ["issue": "mission-\($0)", "originalKey": "beta-key-\($0)"] }]
    }
    func testFiveDistinctSelectionsAndNoImplicitAuthority() throws {
        func decode(_ input: [String: Any]) throws -> (Data, [MacBetaSequence.Turn])? {
            MacBetaSequence.decode(try JSONSerialization.data(withJSONObject: input))
        }
        let good = try XCTUnwrap(decode(selection()))
        XCTAssertEqual(good.1.count, 5)
        XCTAssertNil(try decode(selection(4)))
        XCTAssertNil(try decode(selection(6)))
        var bad = selection()
        var list = try XCTUnwrap(bad["turns"] as? [[String: String]])
        list[4]["issue"] = list[0]["issue"]
        bad["turns"] = list
        XCTAssertNil(try decode(bad))
        list[4]["issue"] = "other"; list[4]["originalKey"] = list[0]["originalKey"]
        bad["turns"] = list
        XCTAssertNil(try decode(bad))
        list[4]["originalKey"] = "unique-key"; list[4]["allowed"] = "true"
        bad["turns"] = list
        XCTAssertNil(try decode(bad))
        bad = selection(); bad["issue"] = "implicit"
        XCTAssertNil(try decode(bad))
    }
    func testFiveTurnsReuseHostAndRefreshOnlyBetweenVerifiedSubmissions() throws {
        let turns = try XCTUnwrap(MacBetaSequence.decode(JSONSerialization.data(withJSONObject: selection()))).turns
        var calls: [String] = []
        let code = MacBetaSequence.execute(turns, refresh: { calls.append("refresh") },
            run: { calls.append($0.issue); return 0 }, report: { _, _ in })
        XCTAssertEqual(code, 0)
        XCTAssertEqual(calls, ["mission-0","refresh","mission-1","refresh","mission-2",
                               "refresh","mission-3","refresh","mission-4"])
        calls = []
        let denied = MacBetaSequence.execute(turns, refresh: { calls.append("refresh") },
            run: { calls.append($0.issue); return $0.issue == "mission-1" ? 17 : 0 }, report: { _, _ in })
        XCTAssertEqual(denied, 17)
        XCTAssertEqual(calls, ["mission-0","refresh","mission-1"])
        calls = []
        struct Denied: Error {}
        XCTAssertThrowsError(try MacBetaSequence.execute(turns, refresh: { throw Denied() },
            run: { calls.append($0.issue); return 0 }, report: { _, _ in }))
        XCTAssertEqual(calls, ["mission-0"])
    }
}
