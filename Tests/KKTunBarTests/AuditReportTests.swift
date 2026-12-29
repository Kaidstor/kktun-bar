import Foundation
import Testing
@testable import KKTunBar

private let reportGroup = WatchGroup(name: "Work", processes: ["editor"])
private let reportTree = [
    11: AuditProcess(name: "editor", parent: 1, started: 100),
    12: AuditProcess(name: "node", parent: 11, started: 110),
    13: AuditProcess(name: "helper", parent: 12, started: 112),
]

private func auditConnection(
    _ remote: String, _ device: String, pid: Int = 13,
    local: String = "10.0.0.1:5000", transport: String = "tcp4",
    down: Int64 = 10, finished: Bool = false
) -> Connection {
    Connection(process: reportTree[pid]?.name ?? "other", pid: pid, transport: transport,
               local: local, remote: remote, device: device, state: "Established",
               bytes: Bytes(down: down, up: 1), finished: finished)
}

private func auditSample(
    _ connections: [Connection], finished: [Connection] = [],
    at time: Double, threads: [Int: T3Thread] = [:]
) -> Sample {
    var scope = AuditScope(owners: AuditScope.tree(reportTree, groups: [reportGroup]),
                           names: [11: "editor", 12: "node", 13: "helper"],
                           threads: threads)
    scope.homeDevice = "utun4"
    return Sample(network: Network(owners: scope.names, connections: connections, finished: finished, source: .nstat),
                  vpn: VPN(device: "utun7"), date: Date(timeIntervalSince1970: time), instant: time, scope: scope)
}

@Test func summaryReportMatchesHistoryOnEqualDateArchivedAndActiveAlerts() throws {
    var audit = ProxyAudit()
    audit.configure(enabled: true, replacing: [], with: [reportGroup])

    let activeOlder = auditConnection("1.1.1.1:443", "en0", pid: 11, local: "10.0.0.1:5001", down: 10)
    let closingSoon = auditConnection("8.8.8.8:443", "en0", pid: 13, local: "10.0.0.1:5002", down: 20)
    audit.read(auditSample([activeOlder, closingSoon], at: 10), groups: [reportGroup], http: true, socks: true)

    // A short-lived finished alert at t=11 is archived before closingSoon (lastSeen=10),
    // and shares t=11 with activeOlder (lower id). Summary must pick the finished alert.
    let activeOlderNext = auditConnection("1.1.1.1:443", "en0", pid: 11, local: "10.0.0.1:5001", down: 40)
    let finishedTie = auditConnection("9.9.9.9:443", "en0", pid: 13, local: "10.0.0.1:5003", down: 55, finished: true)
    audit.read(auditSample([activeOlderNext], finished: [finishedTie], at: 11),
               groups: [reportGroup], http: true, socks: true)

    let shortAt11 = audit.report(history: false, problem: nil)
    let fullAt11 = audit.report(history: true, problem: nil)
    #expect(shortAt11.history == nil)
    #expect(shortAt11.alerts == 3 && shortAt11.alerts == fullAt11.alerts)
    let latest11 = try #require(shortAt11.latestAlert)
    #expect(latest11.id == fullAt11.latestAlert?.id)
    #expect(latest11.address == "9.9.9.9" && !latest11.active)

    // On t=12, a new active alert (higher id) must beat activeOlder at the same lastSeen.
    let activeNewer = auditConnection("8.8.4.4:443", "en0", pid: 13, local: "10.0.0.1:5004", down: 30)
    audit.read(auditSample([activeOlderNext, activeNewer], at: 12),
               groups: [reportGroup], http: true, socks: true)

    let shortAt12 = audit.report(history: false, problem: nil)
    let fullAt12 = audit.report(history: true, problem: nil)
    #expect(shortAt12.alerts == 4 && shortAt12.alerts == fullAt12.alerts)
    let latest12 = try #require(shortAt12.latestAlert)
    #expect(latest12.id == fullAt12.latestAlert?.id)
    #expect(latest12.address == "8.8.4.4" && latest12.active)

    // When all active alerts close together, archived equal-date tie-break still picks activeNewer.
    audit.read(auditSample([], at: 13), groups: [reportGroup], http: true, socks: true)
    let shortAt13 = audit.report(history: false, problem: nil)
    let fullAt13 = audit.report(history: true, problem: nil)
    #expect(shortAt13.alerts == 4 && shortAt13.alerts == fullAt13.alerts)
    #expect(shortAt13.latestAlert?.id == latest12.id && shortAt13.latestAlert?.active == false)
    #expect(shortAt13.totals.map { "\($0.group):\($0.route.rawValue):\($0.active)" } ==
            fullAt13.totals.map { "\($0.group):\($0.route.rawValue):\($0.active)" })
}

@Test func auditReadSeparatesTypedSocketKeysHandlesSameTickReopenAndAttachesLateThread() throws {
    var audit = ProxyAudit()
    audit.configure(enabled: true, replacing: [], with: [reportGroup])

    let tcpA = auditConnection("1.1.1.1:443", "en0", pid: 13, local: "10.0.0.1:6001", transport: "tcp4", down: 100)
    let tcpB = auditConnection("1.1.1.1:443", "en0", pid: 13, local: "10.0.0.1:6002", transport: "tcp4", down: 200)
    let udpA = auditConnection("1.1.1.1:443", "en0", pid: 13, local: "10.0.0.1:6001", transport: "udp4", down: 300)
    let rootConn = auditConnection("8.8.8.8:443", "en0", pid: 11, local: "10.0.0.1:6003", transport: "tcp4", down: 50)
    audit.read(auditSample([tcpA, tcpB, udpA, rootConn], at: 10),
               groups: [reportGroup], http: true, socks: true)
    #expect(audit.report(history: false, problem: nil).alerts == 4)

    // Duplicate active row must deduplicate; late T3Thread attaches to continuing child only, not root.
    let thread = T3Thread(environmentID: "env", id: "thread-1", title: "Audit")
    let tcpA2 = auditConnection("1.1.1.1:443", "en0", pid: 13, local: "10.0.0.1:6001", transport: "tcp4", down: 160)
    let rootConn2 = auditConnection("8.8.8.8:443", "en0", pid: 11, local: "10.0.0.1:6003", transport: "tcp4", down: 90)
    audit.read(auditSample([tcpA2, tcpA2, tcpB, udpA, rootConn2], at: 11, threads: [11: thread, 13: thread]),
               groups: [reportGroup], http: true, socks: true)

    let afterUpdate = audit.report(history: true, problem: nil)
    let childTCPA = try #require(afterUpdate.history?.first { $0.pid == 13 && $0.transport == "tcp4" && $0.bytes.down == 60 })
    #expect(childTCPA.thread == thread)
    let rootFlow = try #require(afterUpdate.history?.first { $0.pid == 11 })
    #expect(rootFlow.thread == nil && rootFlow.bytes.down == 40)

    // Finished flow + brand-new active flow with the exact same 4-tuple in one tick.
    let tcpAFinished = auditConnection("1.1.1.1:443", "en0", pid: 13, local: "10.0.0.1:6001",
                                       transport: "tcp4", down: 210, finished: true)
    let tcpAReopened = auditConnection("1.1.1.1:443", "en0", pid: 13, local: "10.0.0.1:6001",
                                       transport: "tcp4", down: 25)
    audit.read(auditSample([tcpAReopened, tcpB, udpA], finished: [tcpAFinished], at: 12, threads: [13: thread]),
               groups: [reportGroup], http: true, socks: true)

    let afterReopen = audit.report(history: true, problem: nil)
    let closedA = try #require(afterReopen.history?.first { $0.id == childTCPA.id })
    let reopenedA = try #require(afterReopen.history?.first {
        $0.pid == 13 && $0.transport == "tcp4" && $0.active && $0.id != childTCPA.id && $0.bytes.down == 25
    })
    #expect(!closedA.active && closedA.bytes.down == 110)
    #expect(reopenedA.id > closedA.id && reopenedA.thread == thread)
    #expect(afterReopen.totals.first { $0.route == .direct }?.active == 3)
    #expect(afterReopen.alerts == 5)
}
