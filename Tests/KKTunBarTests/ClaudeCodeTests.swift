import Foundation
import Testing
@testable import KKTunBar

private let versions = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent(".local/share/claude/versions").resolvingSymlinksInPath().path
private let group = WatchGroup(name: "Work", processes: ["claude"], auditChildren: .directOnly)

@Test func claudeVersionsRequireTheActualExecutableInTheInstallerDirectory() {
    let command = "2.1.352"
    let paths: [String?] = [
        nil, "/tmp/" + command, versions + "-other/" + command,
        versions + "/bin/" + command, versions + "/2.1.353"
    ]
    for path in paths {
        #expect(ClaudeCode.resolve(command, executable: { path }) == command)
    }
    #expect(ClaudeCode.resolve("2..3", executable: { versions + "/2..3" }) == "2..3")
    #expect(ClaudeCode.resolve("2.12.34567890123", executable: { versions + "/2.12.3456789012345" }) == "claude")
    var lookups = 0
    for name in ["claude", "Claude", "node", "Editor.app", "ssh"] {
        let value = ClaudeCode.resolve(name) { lookups += 1; return nil }
        #expect(value == name)
    }
    #expect(lookups == 0)
}

@Test func claudeNettopFollowsUpgradesWithoutMatchingOtherBinariesOrCountingChildrenAsRoots() throws {
    let entries = [
        11: AuditProcess(name: ClaudeCode.resolve("2.1.352") { versions + "/2.1.352" }, parent: 1, started: 1),
        12: AuditProcess(name: "git", parent: 11, started: 3),
        13: AuditProcess(name: ClaudeCode.resolve("2.1.353") { versions + "/2.1.353" }, parent: 1, started: 2),
        14: AuditProcess(name: ClaudeCode.resolve("2.1.352") { "/tmp/2.1.352" }, parent: 1, started: 1)
    ]
    let owners = AuditScope.tree(entries, groups: [group])
    let scope = AuditScope(owners: owners, names: entries.filter { owners[$0.key] != nil }.mapValues(\.name))
    let raw = """
    ,interface,state,bytes_in,bytes_out,
    2.1.352.11,,,44,45,
    tcp4 10.1.1.1:12<->1.1.1.1:443,en0,Established,44,45,
    git.12,,,55,56,
    tcp4 10.1.1.1:13<->1.1.1.1:443,en0,Established,55,56,
    2.1.353.13,,,33,32,
    tcp4 127.0.0.1:14<->127.0.0.1:10820,lo0,Established,33,32,
    2.1.352.14,,,66,67,
    tcp4 10.1.1.1:15<->1.1.1.1:443,en0,Established,66,67,
    """
    for auditing in [false, true] {
        var state = Snapshot()
        state.configure(WatchConfig(groups: [group], audit: auditing))
        #expect(Sampler.processes(state, http: 99, socks: 100).isEmpty)
        let net = try #require(Sampler.nettopNetwork(raw, scope: scope, auditing: auditing, http: 99, socks: 100))
        #expect(net.connections.map(\.pid) == (auditing ? [11, 12, 13] : [11, 13]))
        state.update(Sample(network: net, scope: scope))
        #expect(state.providers.first?.count == 2)
        if auditing {
            let report = state.audit.report(history: true, problem: nil)
            #expect(report.children[group.name] == 1 && report.processes[group.name] == 3)
            #expect(report.history?.first { $0.pid == 11 }?.origin == "claude")
            #expect(report.history?.first { $0.pid == 12 }?.origin == "claude → git")
            #expect(report.alerts == 2)
        }
    }
}
