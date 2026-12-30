import Foundation
import Testing
@testable import KKTunBar

private let group = WatchGroup(name: "Work", processes: ["editor", "embedded"])
private let tree = [
    11: AuditProcess(name: "editor", parent: 1, started: 100),
    12: AuditProcess(name: "node", parent: 11, started: 110),
    13: AuditProcess(name: "helper", parent: 12, started: 112),
    14: AuditProcess(name: "embedded", parent: 11, started: 113),
    15: AuditProcess(name: "node", parent: 14, started: 114),
    16: AuditProcess(name: "node", parent: 11, started: 90),
    17: AuditProcess(name: "node", parent: 1, started: 108)
]

private func row(_ destination: String, _ device: String, pid: Int = 13, local: String = "test:5555",
                 transport: String = "tcp4", state: String = "Established", down: Int64 = 10) -> Connection {
    Connection(process: tree[pid]?.name ?? "other", pid: pid, transport: transport, local: local,
               remote: destination, device: device, state: state, bytes: Bytes(down: down, up: 1))
}

private func sample(_ rows: [Connection], _ time: Double = 1) -> Sample {
    let scope = AuditScope(owners: AuditScope.tree(tree, groups: [group]), homeDevice: "utun4",
                           homeHosts: ["100.64.42.5": "server.example"])
    return Sample(network: Network(owners: [11: "editor"], connections: rows),
                  vpn: VPN(device: "utun7"), date: Date(timeIntervalSince1970: time), instant: time, scope: scope)
}

private func monitored() -> Snapshot {
    var s = Snapshot()
    s.configure(WatchConfig(groups: [group], audit: true))
    return s
}

@Test func auditFollowsDescendantsAndExcludesUnrelatedProcessesAndReusedParentIDs() throws {
    let owners = AuditScope.tree(tree, groups: [group])
    #expect(Set(owners.keys) == [11, 12, 13, 14, 15])
    #expect(owners[13]?.first?.rootPID == 11)
    #expect(owners[15]?.count == 1 && owners[15]?.first?.rootPID == 14)
    let raw = """
    ,interface,state,bytes_in,bytes_out,
    helper.13,,,44,45,
    tcp4 10.1.1.1:12<->1.1.1.1:8443,en0,Established,44,45,
    node.17,,,55,56,
    tcp4 10.1.1.1:14<->1.1.1.1:443,en0,Established,55,56,
    """
    let parsed = try #require(Network.parse(raw, allowed: Set(owners.keys)))
    #expect(parsed.owners == [13: "helper"] && parsed.connections.map(\.pid) == [13])
    var s = monitored()
    s.update(sample(parsed.connections))
    #expect(s.auditStatus.alerts == 1 && s.providers[0].count == 0)
    #expect(s.auditStatus.children[group.name] == 3 && s.auditStatus.processes[group.name] == 5)
    let flow = try #require(s.auditStatus.latestAlert)
    #expect(flow.process == "helper" && flow.root == "editor" && flow.port == 8443)
    #expect(!s.warnings.isEmpty)
}

@Test func ambiguousLocalAndOtherTunnelDestinationsAreNotInternetBypasses() {
    var s = monitored()
    s.update(sample([
        row("127.0.0.1:3773", "lo0"), row("100.64.42.5:8789", "utun4"),
        row("100.64.42.6:8789", "utun8"), row("192.168.1.1:53", "en0"),
        row("198.18.0.2:443", "en0"), row("8.8.8.8:443", "utun7"),
        row("1.1.1.1:443", ""), row("127.0.0.1:10820", "lo0"),
        row("*.*", "en0", transport: "udp6", state: ""),
        row("1.1.1.1:443", "en0", state: "Listen"), row("1.1.1.1:80", "en0", pid: 17)
    ]))
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.alerts == 0 && report.history?.count == 8)
    #expect(report.history?.first { $0.route == .homeKai }?.hostname == "server.example")
    #expect(Set(report.totals.map(\.route)) == [.local, .homeKai, .otherTunnel, .kkproxy, .privateNetwork, .unknown])
}

@Test func ipv6UsesNettopPortSeparatorAndChecksPublicScopeIncludingMappedAddresses() throws {
    var s = monitored()
    let ips = ["2606:4700:4700::1111", "::ffff:8.8.8.8", "::ffff:192.168.1.1", "::1", "fe80::1%en0", "fd12::a", "2001:db8::1"]
    let rows = ips.map { row($0 + ".443", "en0", transport: "udp6", state: "") }
    s.update(sample(rows))
    #expect(s.auditStatus.alerts == 2)
    #expect(s.auditStatus.latestAlert?.port == 443)
    #expect(WatchGroup(name: "test", processes: ["helper"]).matches(rows[0]))
    #expect(SocketDestination(row("*.*", "en0", transport: "udp6", state: "")) == nil)
}

@Test func portFilterAndAuditAgreeOnScopedAndInvalidEndpoints() throws {
    let scoped = row("[fe80::1%en0]:+443", "en0", transport: "tcp6")
    let target = try #require(SocketDestination(scoped))
    #expect(target.host == "fe80::1" && target.port == 443)
    let watch = WatchGroup(name: "test", processes: ["helper"])
    #expect(watch.matches(scoped))
    for endpoint in ["[%en0]:443", "[*]:443", "[::1]:65536", "[::1]:99999999999999999999999999999"] {
        let conn = row(endpoint, "en0", transport: "tcp6")
        #expect(SocketDestination(conn) == nil)
        #expect(SocketDestination.port(of: conn) == nil)
    }
}

@Test func rootSelectionIncludesNestedRootsAndSkipsDisabledGroups() {
    let disabled = WatchGroup(name: "Off", processes: ["node"], enabled: false)
    let scope = AuditScope.capture(groups: [group, disabled], running: tree, includingChildren: false)
    #expect(scope.names == [11: "editor", 14: "embedded"])
}

@Test func processScanRecoversWhenTheCachedCapacityIsTooSmall() throws {
    var capacity = 1
    let pid = Int(getpid())
    let resized = try AuditScope.runningProcesses(at: .distantFuture, detectClaude: false, capacity: &capacity)
    let current = try #require(resized[pid])
    #expect(capacity > resized.count)
    let next = try AuditScope.runningProcesses(at: .distantFuture, detectClaude: false, capacity: &capacity)
    #expect(next[pid]?.started == current.started)
}

@Test func directHistorySurvivesClosureWithoutDoubleCountingOrCrossingInterfaces() throws {
    var s = monitored()
    let remote = "8.8.8.8:853"
    let first = row(remote, "utun7", down: 500)
    s.update(sample([first], 1))
    s.update(sample([row(remote, "en0", down: 800)], 2))
    let transfer = row(remote, "en0", down: 940)
    s.update(sample([transfer, transfer], 3))
    s.update(sample([], 4))
    let report = s.audit.report(history: true, problem: nil)
    let alert = try #require(report.latestAlert)
    #expect(report.alerts == 1 && !alert.active && alert.bytes == Bytes(down: 140))
    #expect(alert.firstSeen.timeIntervalSince1970 == 2 && alert.lastSeen.timeIntervalSince1970 == 3)
    #expect(report.totals.first { $0.route == .direct }?.active == 0)
    #expect(report.history?.count == 2 && report.totals.first { $0.route == .kkproxy }?.bytes == Bytes())
    s.audit.clear()
    #expect(s.auditStatus.alerts == 0 && s.auditStatus.totals.isEmpty && s.warnings.isEmpty)
}

@Test func watchChangesDropOnlyAffectedAuditGroupsAndResetLongGaps() throws {
    var s = monitored()
    let a = row("8.8.8.8:853", "en0", down: 600)
    s.update(sample([a], 1))
    s.configure(WatchConfig(groups: [group, .codex], audit: true))
    s.update(sample([row("8.8.8.8:853", "en0", down: 700)], 2))
    #expect(s.auditStatus.alerts == 1 && s.auditStatus.latestAlert?.bytes.down == 100)
    s.update(sample([row("8.8.8.8:853", "en0", down: 88_000)], 65))
    #expect(s.auditStatus.totals.first?.bytes.down == 100)
    s.configure(WatchConfig(groups: [.codex], audit: true))
    #expect(s.auditStatus.alerts == 0 && s.auditStatus.totals.isEmpty)
    s.configure(WatchConfig(groups: [group]))
    s.update(sample([a], 70))
    #expect(!s.auditStatus.enabled && s.auditStatus.latestAlert == nil)
}

@Test func auditAlertsRetainPriorityAndUncertainSamplesCannotClaimSuccess() throws {
    var s = monitored()
    s.update(sample([row("1.1.1.1:443", "en0")]))
    for i in 2...160 { s.update(sample([row("127.0.0.1:\(i)", "lo0")], Double(i))) }
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.alerts == 1 && report.history?.count == 129)
    #expect(report.history?.last?.alert == true)
    var broken = sample([], 161)
    broken.scope = AuditScope(error: "No access")
    s.update(broken)
    #expect(s.auditStatus.issue == "No access" && s.auditStatus.alerts == 1)
    #expect(s.auditStatus.message == "No access")
}

@Test func explicitRouteExpectationsCoverChildrenAndDoNotMarkPlannedDirectTraffic() {
    #expect(!AuditRoute.direct.deviation(expected: .direct, port: 443))
    #expect(AuditRoute.kkproxy.deviation(expected: .bridge, port: 443))
    #expect(AuditRoute.bridge.deviation(expected: .http, port: 10819))
    #expect(!AuditRoute.homeKai.deviation(expected: .bridge, port: 8789))
    #expect(!AuditRoute.unknown.deviation(expected: .kkproxy, port: 443))
}

@Test func mixedRoutesRequireTheSameRootInstanceAndAConfirmedBridge() throws {
    let proxy = row("127.0.0.1:10820", "lo0", pid: 11)
    let viaVPN = row("172.217.114.4:443", "utun7")
    let unrelated = row("8.8.8.8:443", "utun7", pid: 15)
    var s = monitored()
    s.update(sample([viaVPN, proxy, unrelated]))
    #expect(s.auditStatus.alerts == 0)
    var second = sample([viaVPN, proxy, unrelated], 2)
    second.httpPID = 99
    second.network.connections.append(row("*:*", "lo0", pid: 99, local: "127.0.0.1:10820", state: "Listen"))
    s.update(second)
    let alert = try #require(s.auditStatus.latestAlert)
    #expect(s.auditStatus.alerts == 1 && alert.reason == .mixed && alert.canResolve)
    #expect(alert.route == .kkproxy && alert.rootPID == 11 && alert.pid == 13)
    s.update(sample([row("1.1.1.1:443", "utun7")], 3))
    #expect(s.auditStatus.alerts == 2)
    var reused = tree
    reused[11] = AuditProcess(name: "editor", parent: 1, started: 120)
    var next = sample([row("1.1.1.1:443", "utun7", pid: 11)], 4)
    next.scope?.owners = AuditScope.tree(reused, groups: [group])
    s.update(next)
    #expect(s.auditStatus.alerts == 2 && s.auditStatus.latestAlert?.active == false)
}

@Test func bridgeOutageKeepsAuditSamplingButEmptyWatchListDoesNotScanTheMac() throws {
    var s = monitored()
    s.update(sample([row("127.0.0.1:10820", "lo0"), row("8.8.8.8:443", "en0")]))
    #expect(!s.ready && s.canStream)
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.history?.contains { $0.route == .unknown && !$0.alert } == true)
    #expect(report.latestAlert?.reason == .direct)
    let all = Sampler.processes(s, http: nil, socks: nil)
    #expect(!Sampler.nettopArguments(all, stream: true).contains("-p"))
    s.configure(WatchConfig(groups: [], audit: true))
    let none = Sampler.processes(s, http: nil, socks: nil)
    #expect(!s.canStream && !s.auditing && s.auditStatus.alerts == 0)
    #expect(Sampler.nettopArguments(none, stream: false).contains("-p"))
}

@Test func tunnelNamesSeparateTotalsAndStayWithHistoryAfterInterfaceReuse() throws {
    var s = monitored()
    let first = row("10.2.0.1:443", "utun8")
    let other = row("10.2.0.2:443", "utun9")
    var a = sample([first, other], 1)
    a.tunnelNames = ["utun8": "Anton", "utun9": "Work"]
    s.update(a)
    #expect(s.auditStatus.message == "Нет предупреждений по правилам")
    var b = sample([row("10.2.0.1:443", "utun8", down: 140), other], 2)
    b.tunnelNames = a.tunnelNames
    s.update(b)
    var c = sample([row("10.2.0.1:443", "utun8", down: 300), row("10.2.0.3:443", "utun10")], 3)
    c.tunnelNames = ["utun8": "New"]
    s.update(c)
    let report = s.audit.report(history: true, problem: nil)
    #expect(Set(report.totals.map(\.title)) == ["Другой туннель", "Anton", "New", "Work"])
    #expect(report.totals.first { $0.vpnName == "Anton" }?.bytes.down == 130)
    #expect(report.totals.first { $0.vpnName == "New" }?.bytes.down == 0)
    #expect(report.history?.first { $0.vpnName == "Anton" }?.active == false)
    #expect(report.message == "Есть неопределённые маршруты")
    #expect(report.alerts == 0)
}

@Test func addressExceptionsReclassifyOnlyTheSelectedGroupAcrossPortsAndKeepHistory() throws {
    let other = WatchGroup(name: "Other", processes: ["editor"])
    let initial = WatchConfig(groups: [group, other], audit: true)
    var s = Snapshot()
    s.configure(initial)
    let root = row("8.8.8.8:443", "en0", pid: 11)
    let child = row("::ffff:8.8.8.8.22", "en0", transport: "tcp6", down: 90)
    for (time, rows) in [[root], [root, child], [root]].enumerated() {
        var frame = sample(rows, Double(time))
        frame.scope?.owners = AuditScope.tree(tree, groups: initial.groups)
        s.update(frame)
    }
    #expect(s.auditStatus.alerts == 4)
    let edited = try initial.changing(WatchChange(action: .edit, name: group.name, ignoreIPs: ["8.8.8.8"]))
    s.configure(edited)
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.alerts == 2 && report.latestAlert?.group == other.name)
    let muted = try #require(report.history?.filter { $0.group == group.name })
    #expect(muted.count == 2 && muted.allSatisfy { !$0.alert && $0.ignoredBy == "ip:8.8.8.8" })
    #expect(muted.contains { !$0.active && $0.bytes.down == 90 })
    s.configure(initial)
    #expect(s.auditStatus.alerts == 4)
}

@Test func domainExceptionsAreExactAndRejectAmbiguousRules() throws {
    var s = monitored()
    var frame = sample([row("8.8.8.8:443", "en0"), row("1.1.1.1:443", "en0")])
    frame.scope?.hostnames = ["8.8.8.8": "Api.Example.org.", "1.1.1.1": "sub.api.example.org"]
    s.update(frame)
    let config = WatchConfig(groups: [group], audit: true)
    guard case .change(let change) = try BarCommand.parse(["watch", "edit", group.name, "--ignore-domain", "API.EXAMPLE.org."])
    else { throw BarError("Ошибка разбора команды") }
    let edited = try config.changing(change)
    #expect(edited.groups.first?.ignoreDomains == ["api.example.org"])
    s.configure(edited)
    #expect(s.auditStatus.alerts == 1 && s.auditStatus.latestAlert?.address == "1.1.1.1")
    for bad in ["*.example.org", "example.org:443", "1.2.3.4", "https://example.org", "a..org"] {
        #expect(throws: BarError.self) { try config.changing(WatchChange(action: .edit, name: group.name, ignoreDomains: [bad])) }
    }
    #expect(throws: BarError.self) { try config.changing(WatchChange(action: .edit, name: group.name, ignoreIPs: ["8.8.8.8/8"])) }
    #expect(throws: BarError.self) { try config.changing(WatchChange(action: .edit, name: group.name, ignoreIPs: ["8.8.8.8", "::ffff:8.8.8.8"])) }
}

@Test func failedDNSCanRecoverButLaterRotationsCannotRewriteClosedTraffic() throws {
    let name = "api.example.org"
    var config = WatchConfig(groups: [group], audit: true)
    config.groups[0].ignoreDomains = [name]
    var s = Snapshot()
    s.configure(config)
    let known = row("9.9.9.9:443", "en0")
    let live = row("8.8.8.8:443", "en0")
    var first = sample([live, known, row("1.1.1.1:22", "en0")])
    first.scope?.hostnames = ["9.9.9.9": "other.example.org"]
    s.update(first)
    s.update(sample([live, known], 2))
    s.audit.updateDNS([name: []], groups: config.groups)
    #expect(s.auditStatus.alerts == 3)
    s.audit.updateDNS([name: ["8.8.8.8", "1.1.1.1", "9.9.9.9"]], groups: config.groups)
    #expect(s.auditStatus.alerts == 1 && s.auditStatus.latestAlert?.address == "9.9.9.9")
    s.audit.updateDNS([name: ["8.8.4.4"]], groups: config.groups)
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.alerts == 2 && report.history?.first(where: { !$0.active })?.ignoredBy == "dns:" + name)
    config.groups[0].ignoreDomains = nil
    s.configure(config)
    #expect(s.auditStatus.alerts == 3)
}

@Test func compoundRulesMatchAllFieldsWithinOneRuleAndPreserveClosedDNS() throws {
    let original = WatchConfig(groups: [group], audit: true)
    let args = ["watch", "edit", group.name,
                "--add-rule", "root=editor,process=helper,route=direct,port=443,domain=api.example.org",
                "--add-rule", "process=node,ip=::ffff:1.1.1.1,port=22"]
    guard case .change(let change) = try BarCommand.parse(args) else { throw BarError("Expected watch edit") }
    let config = try original.changing(change)
    var s = monitored()
    let live = row("8.8.8.8:443", "en0")
    let ssh = row("1.1.1.1:22", "en0", pid: 12)
    var first = sample([live, ssh, row("8.8.8.8:22", "en0"), row("8.8.8.8:443", "en0", pid: 12),
                        row("8.8.4.4:443", "en0"), row("1.1.1.1:22", "en0"), row("9.9.9.9:443", "en0")])
    first.scope?.hostnames = ["9.9.9.9": "other.example.org"]
    s.update(first)
    s.configure(config)
    #expect(s.auditStatus.alerts == 6)
    s.audit.updateDNS(["api.example.org": ["8.8.8.8", "9.9.9.9"]], groups: config.groups)
    let report = s.audit.report(history: true, problem: nil)
    let muted = try #require(report.history?.filter { !$0.alert })
    #expect(report.alerts == 5 && muted.count == 2)
    #expect(muted.contains { $0.pid == 13 && $0.port == 443 && $0.ignoredBy == "rule:1" })
    #expect(muted.contains { $0.pid == 12 && $0.port == 22 && $0.ignoredBy == "rule:2" })
    s.update(sample([], 2))
    s.audit.updateDNS(["api.example.org": ["8.8.4.4"]], groups: config.groups)
    #expect(s.auditStatus.alerts == 5)
    s.configure(original)
    #expect(s.auditStatus.alerts == 7)
}

@Test func childRulesReclassifyLiveAndClosedFlowsWithoutLosingCounters() throws {
    var s = monitored()
    let proxy = row("127.0.0.1:10820", "lo0", pid: 11)
    let vpn = row("8.8.8.8:443", "utun7")
    let direct = row("1.1.1.1:443", "en0")
    let root = row("9.9.9.9:443", "en0", pid: 11)
    var initial = sample([vpn, proxy, direct, root])
    initial.httpPID = 99
    initial.network.connections.append(row("*:*", "lo0", pid: 99, local: "127.0.0.1:10820", state: "Listen"))
    s.update(initial)
    s.update(sample([row("1.1.1.1:443", "en0", down: 440), root], 2))
    #expect(s.auditStatus.alerts == 3)
    var updated = group
    updated.auditChildren = .directOnly
    s.configure(WatchConfig(groups: [updated], audit: true))
    #expect(s.auditStatus.alerts == 2)
    let closed = try #require(s.audit.report(history: true, problem: nil).history?.first { $0.route == .kkproxy })
    #expect(!closed.active && !closed.alert && closed.reason == .mixed && closed.ignoredBy == "direct-only")
    updated.auditChildren = ChildAlerts.none
    s.configure(WatchConfig(groups: [updated], audit: true))
    #expect(s.auditStatus.alerts == 1 && s.auditStatus.latestAlert?.pid == 11)
    updated.auditChildren = nil
    updated.ignoreChildProcesses = ["node"]
    s.configure(WatchConfig(groups: [updated], audit: true))
    let ignored = try #require(s.audit.report(history: true, problem: nil).history?.first { $0.pid == 13 && $0.active })
    #expect(ignored.ignoredBy == "process:node" && !ignored.alert && ignored.bytes.down == 430)
    #expect(s.auditStatus.alerts == 1 && s.auditStatus.latestAlert?.pid == 11)
    updated.auditDirect = .allow
    s.configure(WatchConfig(groups: [updated], audit: true))
    #expect(s.auditStatus.alerts == 0 && s.warnings.isEmpty)
    s.configure(WatchConfig(groups: [group], audit: true))
    #expect(s.auditStatus.alerts == 3 && s.auditStatus.totals.first { $0.route == .direct }?.bytes.down == 430)
}

@Test func knownVPNOnlyCountsAsMixedForInternetAndAllowsOptOut() throws {
    var s = monitored()
    var a = sample([row("1.1.1.1:443", "utun8"), row("10.0.0.1:443", "utun8"),
                    row("127.0.0.1:10820", "lo0", pid: 11),
                    row("*:*", "lo0", pid: 99, local: "127.0.0.1:10820", state: "Listen")])
    a.httpPID = 99
    a.tunnelNames = ["utun8": "Anton"]
    s.update(a)
    #expect(s.auditStatus.alerts == 1 && s.auditStatus.latestAlert?.vpnName == "Anton")
    var updated = group
    updated.auditMixed = .allow
    s.configure(WatchConfig(groups: [updated], audit: true))
    #expect(s.auditStatus.alerts == 0)
    updated.expected = .bridge
    s.configure(WatchConfig(groups: [updated], audit: true))
    s.update(a)
    #expect(s.auditStatus.latestAlert?.reason == .unexpectedRoute)
}

@Test func ignoredCommandsCannotEvictAlertsOrSilenceNestedRoots() throws {
    var s = monitored()
    var updated = group
    updated.ignoreChildProcesses = ["node"]
    s.configure(WatchConfig(groups: [updated], audit: true))
    s.update(sample([row("1.1.1.1:443", "en0", pid: 14)]))
    for i in 2...160 { s.update(sample([row("8.8.8.8:\(i)", "en0")], Double(i))) }
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.alerts == 1 && report.latestAlert?.pid == 14 && report.history?.count == 129)
    #expect(report.history?.last?.alert == true)
}
