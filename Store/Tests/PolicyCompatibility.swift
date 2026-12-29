import Foundation

// The previous provider decodes the entire policy before it starts processing any flow.
private struct PreviousPolicy: Decodable {
    let rules: [Rule]
    let uid: uid_t
    let versions: String
    struct Rule: Decodable {
        enum Mode: String, Decodable { case off, noDirect = "no-direct", bridge = "bridge-only" }
        let group: String
        let processes: [String]
        let mode: Mode
        let children: ChildBlock
        let exceptions: [String]
    }
}

@main
struct PolicyCompatibility {
    static func main() throws {
        let rule = BlockRule(group: "Observed", processes: ["test"], mode: .monitor)
        let strict = BlockRule(group: "Strict", processes: ["probe"], mode: .bridge, children: .off,
                               allowedIPs: ["100.64.42.0/24"], allowLocal: true)
        let policy = BlockPolicy(uid: getuid(), versions: "", rules: [rule, strict])
        let data = try JSONEncoder().encode(policy)
        let previous = try JSONDecoder().decode(PreviousPolicy.self, from: data)
        precondition(previous.rules.map(\.mode) == [.off, .bridge])
        let active = try JSONDecoder().decode(BlockPolicy.self, from: data)
        precondition(active == policy && active.match(["test"])?.mode == .monitor)
        precondition(active.match(["probe", "test"])?.mode == .bridge)
        for host in ["192.168.1.54", "127.0.0.1", "100.64.42.8", "::ffff:100.64.42.8", "fd00::1"] {
            let mode = active.match(["probe", "test"], destination: SocketTarget.canonical(host))?.mode
            precondition(mode == .monitor)
        }
        let external = SocketTarget.canonical("203.0.113.1")
        precondition(active.match(["probe"], destination: external)?.mode == .bridge)
        precondition(active.match(["codex"], destination: external) == nil)
        let legacy = #"{"uid":501,"versions":"","rules":[{"group":"Old","processes":["probe"],"mode":"no-direct","children":"inherit","exceptions":[]}]}"#
        let migrated = try JSONDecoder().decode(BlockPolicy.self, from: Data(legacy.utf8))
        precondition(migrated.match(["probe"])?.mode == .noDirect)
        print("Store monitor -> legacy off. Strict rule unchanged. Legacy no-direct -> Store no-direct. Scoped exceptions OK.")
    }
}
