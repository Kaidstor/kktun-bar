import Foundation
import Testing
@testable import KKTunBar

private func changed(_ args: [String], in config: WatchConfig = WatchConfig()) throws -> WatchConfig {
    guard case .change(let change) = try BarCommand.parse(["watch"] + args) else { throw BarError("Expected watch") }
    return try config.changing(change)
}

@Test func editsArePartialButListsAreReplacedAndNamesAreUnique() throws {
    let a = try changed(["add", "Agent", "--process", "foo", "--process", "Foo Helper", "--expect", "bridge"])
    let b = try changed(["edit", "agent", "--name", "Работа", "--port", "443", "--port", "8443"], in: a)
    let c = try changed(["edit", "Работа", "--process", "new"], in: b)
    #expect(c.groups.last == WatchGroup(name: "Работа", processes: ["new"], ports: [443, 8443], expected: .bridge))
    #expect(try changed(["remove", "работа"], in: c) == WatchConfig())
    for args in [
        ["add", "aGeNt", "--process", "x"], ["edit", "Agent", "--name", "codex"],
        ["edit", "Agent", "--port", "0"], ["edit", "Agent", "--port", "65536"],
        ["edit", "Agent", "--process", "a", "--process", "a"], ["edit", "Agent", "--process", "-p"],
        ["edit", "Agent", "--process", "1234"], ["add", "bad\nname", "--process", "x"],
        ["add", "missing", "--expect", "direct"], ["disable", "Agent", "extra"],
        ["remove", "unknown"], ["edit", "Agent", "--expect", "typo"], ["edit", "Agent", "--name"]
    ] {
        #expect(throws: BarError.self) { try changed(args, in: a) }
    }
}

@Test func processLimitCountsUniqueEnabledNamesAndReservesBothBridgeJobs() throws {
    let names = (0..<18).map { "app\($0)" }
    let config = WatchConfig(groups: [WatchGroup(name: "a", processes: names),
                                     WatchGroup(name: "b", processes: names),
                                     WatchGroup(name: "c", processes: ["extra"], enabled: false)])
    #expect(try config.validated() == config)
    #expect(throws: BarError.self) { try changed(["enable", "c"], in: config) }
}

@Test func auditRulesRoundTripOldConfigAndClearWithoutChangingOtherGroups() throws {
    let directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    var store = WatchStore(directory: directory)
    try store.reload()
    let file = directory.appendingPathComponent("config.json")
    let before = try Data(contentsOf: file)
    let next = try changed(["edit","Gemini","--audit-children","direct-only","--ignore-child","zsh",
                            "--ignore-child","Google Chrome Helper","--audit-mixed","allow","--audit-direct","allow"])
    try store.save(next)
    var loaded = WatchStore(directory: directory)
    try loaded.reload()
    #expect(loaded.current.groups[0].auditChildren == .directOnly)
    #expect(loaded.current.groups[0].ignoreChildProcesses == ["zsh", "Google Chrome Helper"])
    #expect(loaded.current.groups[1] == .codex)
    let none = try changed(["edit","Gemini","--audit-children","none"], in: loaded.current)
    #expect(none.groups[0].auditChildren == ChildAlerts.none)
    #expect(none.groups[0].ignoreChildProcesses == next.groups[0].ignoreChildProcesses)
    try loaded.save(changed(["edit","Gemini","--audit-children","all","--ignore-child","-",
                             "--audit-mixed","warn","--audit-direct","warn"], in: none))
    #expect(try Data(contentsOf: file) == before)
    for options in [["--ignore-child","-","--ignore-child","ssh"],["--ignore-child","agy"],
                    ["--ignore-child","/bin/sh"],["--ignore-child","zsh","--ignore-child","zsh"],
                    ["--audit-mixed","true"],["--audit-direct","none"],["--audit-children","sometimes"]] {
        #expect(throws: BarError.self) { try changed(["edit","Gemini"] + options) }
    }
}

@Test func codexChromeExceptionIsNarrowAndCanBeRemovedFromExistingSettings() throws {
    let directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    var store = WatchStore(directory: directory)
    try store.reload()
    let old = WatchConfig(groups: [WatchGroup(name: "Codex", processes: ["codex", "ChatGPT"])], audit: true)
    try JSONEncoder().encode(old).write(to: directory.appendingPathComponent("config.json"))
    try store.reload()

    let helper = "Google Chrome Helper (Aperitif)"
    let thread = T3Thread(environmentID: "local", id: "test", title: "Test")
    let tree = [10: AuditProcess(name: "codex", parent: 1, started: 1),
                11: AuditProcess(name: helper, parent: 10, started: 2),
                12: AuditProcess(name: "curl", parent: 10, started: 3)]
    let scope = AuditScope(owners: AuditScope.tree(tree, groups: store.current.groups), threads: [11: thread])
    func row(_ pid: Int, _ target: String, _ device: String) -> Connection {
        Connection(process: tree[pid]?.name ?? "bridge", pid: pid, transport: "tcp4",
                   local: pid == 99 ? "127.0.0.1:10820" : "local:3000", remote: target, device: device,
                   state: pid == 99 ? "Listen" : "Established", bytes: Bytes(down: 42, up: 1))
    }
    var s = Snapshot()
    s.configure(store.current)
    var sample = Sample(network: Network(owners: [10: "codex"]), httpPID: 99, vpn: VPN(device: "utun7"),
                        date: Date(timeIntervalSince1970: 1), instant: 1, scope: scope)
    s.update(sample)
    sample.network.connections = [row(99, "*:*", "lo0"), row(10, "127.0.0.1:10820", "lo0"),
                                  row(11, "1.1.1.1:443", "utun7"), row(11, "8.8.8.8:443", "en0"),
                                  row(11, "1.1.1.1:8443", "utun7"), row(12, "1.1.1.1:443", "utun7")]
    sample.date.addTimeInterval(1)
    sample.instant += 1
    s.update(sample)
    let flow = try #require(s.audit.report(history: true, problem: nil).history?.first {
        $0.pid == 11 && $0.route == .kkproxy && $0.port == 443
    })
    #expect(!flow.alert && flow.reason == .mixed && flow.ignoredBy == "rule:1")
    #expect(s.auditStatus.alerts == 3)

    s.update(Sample(network: Network(), date: sample.date.addingTimeInterval(1), instant: 3, scope: scope))
    let rule = "root=codex,process=\(helper),route=kkproxy,port=443,reason=mixed"
    try store.save(changed(["edit", "Codex", "--remove-rule", rule], in: store.current))
    var reopened = WatchStore(directory: directory)
    try reopened.reload()
    s.configure(reopened.current)
    let restored = try #require(s.audit.report(history: true, problem: nil).history?.first { $0.id == flow.id })
    #expect(restored.alert && !restored.active && restored.thread == thread && restored.bytes.down == 42)
    #expect(s.auditStatus.alerts == 4)
    let defaults = try changed(["edit", "Codex", "--add-rule", rule], in: reopened.current)
    #expect(defaults.groups == [.codex])
    s.configure(defaults)
    #expect(s.auditStatus.alerts == 3)
    s.configure(try changed(["edit", "Codex", "--expect", "bridge"], in: defaults))
    s.update(sample)
    #expect(s.auditStatus.alerts == 4)
}

@Test func disabledLegacyPresetStaysRemovedWhenOtherRulesChange() throws {
    let legacy = WatchGroup(name: "Work", processes: ["codex"], auditChromeHelper: .warn)
    let config = try WatchConfig(groups: [legacy]).validated()
    let rule = "process=curl,domain=Example.org.,port=443"
    let added = try changed(["edit", "Work", "--add-rule", rule], in: config)
    let enabled = try changed(["edit", "Work", "--audit-chrome-helper", "allow"], in: added)
    #expect(enabled != added)
    #expect(try changed(["edit", "Work", "--audit-chrome-helper", "warn"], in: enabled) == added)
    #expect(try changed(["edit", "Work", "--remove-rule", "port=443,domain=example.org,process=curl"], in: added) == config)
    for bad in ["", "process=curl,prot=443", "process=curl,port=", "port=22,port=443", "process=curl,port=0",
                "ip=1.1.1.1,domain=example.org", "port=443,domain=example.org,process=curl"] {
        #expect(throws: BarError.self) { try changed(["edit", "Work", "--add-rule", bad], in: added) }
    }
}

private func watchSample(_ rows: String, at time: Double = 2) throws -> Sample {
    let text = ",interface,state,bytes_in,bytes_out,\nagent.22,,,100,50,\n" + rows
    return Sample(network: try #require(Network.parse(text)), vpn: VPN(device: "utun3"),
                  date: Date(timeIntervalSince1970: time), instant: time)
}

private let http = "tcp4 127.0.0.1:3919<->127.0.0.1:10820,lo0,Established,100,50,\n"
private let direct = "udp4 192.0.2.1:3910<->192.0.2.2:8443,en0,,200,10,\n"

@Test func hidingInactiveGroupsDoesNotStopObservationOrTurnAnIdleSessionIntoAnAbsentOne() throws {
    let active = WatchGroup(name: "Work", processes: ["agent"], expected: .bridge)
    var s = Snapshot()
    s.configure(WatchConfig(groups: [active, .gemini, WatchGroup(name: "Off", processes: ["agent"], enabled: false)]))
    s.update(Sample(network: Network(), instant: 0))
    #expect(s.panelGroups(showInactive: false).isEmpty)
    #expect(s.panelGroups(showInactive: true).map(\.id) == ["Work", "Gemini"])
    s.update(try watchSample("", at: 1))
    #expect(s.panelGroups(showInactive: false).map(\.id) == ["Work"])
    #expect(s.providers[0].observation(s) == .noConnections)
    s.update(try watchSample(http, at: 2))
    s.update(Sample(network: Network(), instant: 3))
    #expect(s.panelGroups(showInactive: false).isEmpty)
    #expect(s.enabled.map(\.id) == ["Work", "Gemini"])
    #expect(ControlReply.report(s, issue: nil, history: true).apps?.first?.state == .notObserved)
    s.update(try watchSample(http, at: 4))
    #expect(s.panelGroups(showInactive: false).first?.observation(s) == .match)
}

@Test func groupEditorRejectsIncompleteValuesAndPreservesAlertRules() throws {
    let source = WatchGroup(name: "Original", processes: ["agent"], auditChildren: .directOnly, ignoreChildProcesses: ["git"])
    let config = WatchConfig(groups: [source])
    func edit(_ processes: String, _ ports: String) throws -> WatchConfig {
        try config.changing(.form(original: source, name: "  Renamed ", processes: processes,
                                  ports: ports, expected: .http))
    }
    let result = try #require(edit("agent, helper", "443, 10820").groups.first)
    #expect(result.name == "Renamed" && result.processes == ["agent", "helper"] && result.ports == [443, 10820])
    #expect(result.auditChildren == .directOnly && result.ignoreChildProcesses == ["git"])
    for pair in [("", "443"), ("agent, ", "443"), ("agent", "443,"), ("agent", "443, foo"), ("agent", "")] {
        #expect(throws: BarError.self) { try edit(pair.0, pair.1) }
    }
}

@Test func mixedPathsWarnButMissingObservationsNeverAssertComplianceOrMismatch() throws {
    var s = Snapshot()
    let group = WatchGroup(name: "A", processes: ["agent"], ports: [8443, 10820], expected: .bridge)
    s.configure(WatchConfig(groups: [group]))
    func state() -> Observation { s.providers[0].observation(s) }
    #expect(state() == .noData)
    s.update(Sample(network: Network(), instant: 0))
    #expect(state() == .notObserved)
    s.update(try watchSample("tcp4 127.0.0.1:1234<->127.0.0.1:443,lo0,Established,1,1,\n"))
    #expect(state() == .noConnections && s.warnings.isEmpty)
    s.update(try watchSample(http))
    #expect(state() == .match)
    let unknown = direct.replacingOccurrences(of: ",en0,", with: ",,")
    s.update(try watchSample(http + unknown))
    #expect(state() == .unknown && s.warnings.isEmpty)
    s.update(try watchSample(http + unknown + direct))
    #expect(state() == .mismatch && s.warnings.count == 1)
    #expect(s.warnings[0].contains("en0") && s.warnings[0].contains("KKTun"))
    s.problem = "error"
    let report = ControlReply.report(s, issue: s.problem, history: true)
    #expect(state() == .noData && s.warnings.isEmpty && report.apps?.first?.connections == nil)
    #expect(report.apps?.first?.routes.isEmpty == true && report.bridge == nil)
    #expect(Route.other("utun8").matches(.kkproxy, vpn: VPN()) == nil)
    #expect(Route.other("utun8").matches(.kkproxy, vpn: VPN(device: "utun3")) == false)
    #expect(Route.other("en0").matches(.direct, vpn: VPN()) == true)
}

@Test func filterChangesDiscardOldBytesButOtherEditsKeepTimestampedHistory() throws {
    var s = Snapshot()
    let config = WatchConfig(groups: [WatchGroup(name: "A", processes: ["agent"])])
    s.configure(config)
    for i in 1...40 {
        s.update(try watchSample(http.replacingOccurrences(of: "100,50", with: "\(100 * i),50"), at: Double(i)))
    }
    guard case .change(let rename) = try BarCommand.parse(["watch", "edit", "A", "--name", "B", "--expect", "http"])
    else { throw BarError("Expected rename") }
    let renamed = try config.changing(rename)
    s.configure(renamed, change: rename)
    let report = ControlReply.report(s, issue: nil, history: true)
    let traffic = try #require(report.apps?.first?.traffic)
    #expect(traffic.bytes.down == 3900 && traffic.history?.count == 36)
    #expect(traffic.history?.first?.at == Date(timeIntervalSince1970: 5))
    #expect(traffic.history?.last?.bytesPerSecond.down == 100)
    #expect(s.providers[0].observation(s) == .match)
    s.configure(try changed(["edit", "B", "--port", "8443"], in: renamed))
    #expect(s.providers[0].observation(s) == .noData && s.providers[0].meter.total == Bytes())
    let off = try changed(["disable", "B"], in: renamed)
    s.configure(off)
    s.update(try watchSample(http))
    #expect(s.enabled.isEmpty && s.providers[0].observation(s) == .disabled)
    s.configure(try changed(["enable", "B"], in: off))
    #expect(s.providers[0].observation(s) == .noData)
}

private func temporaryDirectory() -> URL {
    URL(fileURLWithPath: "/tmp/bar-test-" + UUID().uuidString)
}

@Test func corruptExternalChangesStaleWritersAndSymlinksDoNotOverwriteSettings() throws {
    let directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let file = directory.appendingPathComponent("config.json")
    var store = WatchStore(directory: directory)
    try store.reload()
    var stale = store
    let config = try changed(["disable", "Gemini"])
    try store.save(config)
    #expect(throws: BarError.self) { try stale.save(WatchConfig()) }
    try stale.reload()
    #expect(stale.current == config)
    let bytes = try Data(contentsOf: file)
    #expect(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int == 0o600)
    let unknown = String(decoding: bytes, as: UTF8.self).replacingOccurrences(of: "\"groups\"", with: "\"oops\":0,\"groups\"")
    for corrupt in ["{", unknown, "{\"groups\":[],\"version\":2}"] {
        try Data(corrupt.utf8).write(to: file)
        #expect(throws: BarError.self) { try store.reload() }
        #expect(store.current == config)
        #expect(throws: BarError.self) { try store.save(WatchConfig()) }
    }
    let target = directory.appendingPathComponent("target")
    try bytes.write(to: target)
    try FileManager.default.removeItem(at: file)
    try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
    #expect(throws: BarError.self) { try store.reload() }
    #expect(throws: BarError.self) { try store.save(WatchConfig()) }
    #expect(try Data(contentsOf: target) == bytes)
}

@Test func privateSocketRefusesSecondListenerAndWrongVersionWithoutBreakingClients() async throws {
    let directory = temporaryDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let handler: ControlSocket.Handler = { _ in ControlReply(groups: WatchConfig().groups) }
    let server = try ControlSocket(directory: directory, handler: handler)
    defer { withExtendedLifetime(server) {} }
    for (url, mode) in [(directory, 0o700), (directory.appendingPathComponent("control.sock"), 0o600)] {
        #expect(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int == mode)
    }
    #expect(throws: BarError.self) { try ControlSocket(directory: directory, handler: handler) }
    for version in [2, 1] {
        let data = try await Task.detached {
            try ControlSocket.call(ControlRequest(version: version, args: ["watch", "list"]), directory: directory)
        }.value
        let reply = try JSONDecoder().decode(ControlReply.self, from: data)
        #expect(reply.ok == (version == 1))
        #expect(reply.groups == (version == 1 ? WatchConfig().groups : nil))
    }
}
