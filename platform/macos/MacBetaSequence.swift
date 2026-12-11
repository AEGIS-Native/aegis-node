import Foundation

// Explicit, bounded beta sequence. This does not create authority, select a
// mission, retry a mutation or persist a receipt. The native run verifies each.
struct MacBetaSequence {
    struct Turn: Equatable {
        let issue: String
        let key: String
    }
    static func decode(_ raw: Data) -> (base: Data, turns: [Turn])? {
        guard (1...4096).contains(raw.count),
              var object = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              object["issue"] == nil, object["originalKey"] == nil,
              let list = object.removeValue(forKey: "turns") as? [[String: Any]],
              list.count == 5 else { return nil }
        var turns: [Turn] = []
        var issues = Set<String>(), keys = Set<String>()
        for item in list {
            guard Set(item.keys) == ["issue", "originalKey"],
                  let issue = item["issue"] as? String, let key = item["originalKey"] as? String,
                  (1...256).contains(issue.utf8.count),
                  !issue.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
                  (8...80).contains(key.utf8.count),
                  key.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) ||
                      (48...57).contains($0) || $0 == 45 || $0 == 95 }),
                  issues.insert(issue).inserted, keys.insert(key).inserted else { return nil }
            turns.append(Turn(issue: issue, key: key))
        }
        object["issue"] = turns[0].issue
        object["originalKey"] = turns[0].key
        guard let base = try? JSONSerialization.data(withJSONObject: object) else { return nil }
        return (base, turns)
    }
    // Only code 0 (native exact new submission) permits the next turn.
    // Historical recovery, denial, exception and uncertainty stop immediately.
    static func execute(_ turns: [Turn], refresh: () throws -> Void,
                        run: (Turn) throws -> Int32,
                        report: (Int, Int32) -> Void) rethrows -> Int32 {
        guard turns.count == 5, Set(turns.map { $0.issue }).count == 5,
              Set(turns.map { $0.key }).count == 5 else { return 2 }
        for (index, turn) in turns.enumerated() {
            if index != 0 { try refresh() }
            let code = try run(turn)
            report(index + 1, code)
            if code != 0 { return code }
        }
        return 0
    }
}
