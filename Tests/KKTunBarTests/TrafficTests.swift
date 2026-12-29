import Testing
import Foundation
@testable import KKTunBar

private extension Snapshot {
    var gemini: Provider { providers[0] }
    var gpt: Provider { providers[1] }
}

private let sample = """
,interface,state,bytes_in,bytes_out,
kktun-rs.8,,,1000000,2000000,
tcp4 127.0.0.1:10819<->*:*,lo0,Listen,,,
udp4 100.64.42.2:5555<->100.64.42.13:4433,utun1,,900000,900000,
tcp4 127.0.0.1:10819<->127.0.0.1:5000,lo0,Established,100,200,
Python.9,,,100,200,
tcp4 127.0.0.1:10820<->*:*,lo0,Listen,,,
tcp4 127.0.0.1:5000<->127.0.0.1:10819,lo0,Established,200,100,
agy.10,,,100,200,
tcp4 127.0.0.1:5001<->127.0.0.1:10820,lo0,Established,200,100,
codex.11,,,200,400,
tcp4 127.0.0.1:5322<->127.0.0.1:3773,lo0,Established,30,290,
tcp4 198.18.0.2:4444<->192.0.2.1:443,utun7,Established,700,400,
"""

private func read(_ text: String, _ instant: Double) throws -> Sample {
    let vpn = VPN.read(status: "Connected\n  InterfaceName : en0\n  InterfaceName : utun7")
    return Sample(network: try #require(Network.parse(text)), httpPID: 9, socksPID: 8,
                  vpn: vpn, instant: instant)
}

@Test func bridgeDoesNotCountBothLoopbackEndsOrQuicKeepalives() throws {
    var state = Snapshot()
    state.update(try read(sample, 10))
    #expect(state.ready && state.bridge.rate == Bytes() && state.clients == 1)
    #expect(state.gpt.routes == [.vpn] && state.gpt.count == 1)
    #expect(state.gemini.routes == [.http] && state.device == "utun1")
    let idle = sample.replacingOccurrences(of: "900000", with: "940000")
    state.update(try read(idle, 12))
    #expect(state.bridge.total == Bytes() && !state.active)
    #expect(state.wire.total == Bytes(down: 40_000, up: 40_000))
    let active = idle.replacingOccurrences(of: "Established,100,200", with: "Established,110,400")
        .replacingOccurrences(of: "Established,200,100", with: "Established,400,110")
    state.update(try read(active, 14))
    #expect(state.bridge.rate == Bytes(down: 100, up: 5))
    #expect(state.bridge.total == state.gemini.meter.total)
    state.update(try read(sample, 16))
    #expect(state.bridge.rate == Bytes())
}

@Test func applicationGraphsKeepBridgeAndVpnTrafficSeparate() throws {
    var state = Snapshot()
    state.update(try read(sample, 10))
    let download = sample.replacingOccurrences(of: "10820,lo0,Established,200,100", with: "10820,lo0,Established,2200,100")
    state.update(try read(download, 12))
    let upload = download.replacingOccurrences(of: "utun7,Established,700,400", with: "utun7,Established,700,6400")
    state.update(try read(upload, 14))
    #expect(state.gemini.meter.history == [Bytes(down: 1_000), Bytes()])
    #expect(state.gpt.meter.history == [Bytes(), Bytes(up: 3_000)])
    #expect(state.bridge.history == [Bytes(), Bytes()])
}

@Test func bridgeWarningDistinguishesIdleFromFailureAndClearsOnRecovery() throws {
    var state = Snapshot()
    #expect(state.bridgeIssue(exitFailed: false) == nil)
    var idle = try read(sample, 10)
    idle.network.connections.removeAll { $0.state != "Listen" }
    state.update(idle)
    #expect(state.endpoint.isEmpty && state.bridgeIssue(exitFailed: false) == nil)
    #expect(state.bridgeIssue(exitFailed: true) == "Не удалось проверить выход через мост")

    var broken = idle
    broken.httpPID = nil
    broken.network.connections.removeAll { $0.pid == 8 }
    state.update(broken)
    #expect(state.bridgeIssue(exitFailed: true) == "HTTP-прокси не запущен\nПорт SOCKS 10819 недоступен")
    state.update(idle)
    #expect(state.bridgeIssue(exitFailed: false) == nil)
    #expect(Snapshot(problem: "Нет данных").bridgeIssue(exitFailed: true) == "Нет данных")
}

@Test func skippedExitCheckIsDiscardedWhenPortReopensWithoutRestart() throws {
    var state = Snapshot()
    state.update(try read(sample, 10))
    state.http = false
    let skipped = ExitCheck(time: Date(), bridgeTested: false, bridge: nil, system: nil,
                            bridgeID: state.socksPID, httpID: state.httpPID, vpn: state.vpn)
    #expect(skipped.current(for: state) && !skipped.failed)
    state.update(try read(sample, 12))
    #expect(!skipped.current(for: state))
}

@Test @MainActor func hidingExitAddressesPreservesFailureUntilNextSuccessfulCheck() throws {
    let panel = Monitor()
    panel.snapshot.update(try read(sample, 10))
    func result(bridge: String?) -> ExitCheck {
        ExitCheck(time: Date(), bridgeTested: true, bridge: bridge, system: "192.0.2.1",
                  bridgeID: 8, httpID: 9, vpn: panel.snapshot.vpn)
    }

    panel.showExits(result(bridge: nil))
    panel.toggleExits()
    #expect(!panel.showingExits && panel.bridgeIssue != nil)
    panel.showExits(result(bridge: "192.0.2.2"))
    #expect(panel.showingExits && panel.bridgeIssue == nil)
    panel.hideExits()
    #expect(!panel.showingExits && panel.check == nil)
}

@Test func noStaleTrafficAfterWakeOrMissingListeners() throws {
    var state = Snapshot()
    state.update(try read(sample, 10))
    var changed = try read(sample.replacingOccurrences(of: ",100,200,", with: ",500,700,"), 300)
    changed.socksPID = 98
    state.update(changed)
    #expect(!state.ready && state.endpoint.isEmpty && !state.active)
    #expect(state.bridge.history.isEmpty)
    #expect(VPN.read(status: "Disconnected\nInterfaceName : utun7").device.isEmpty)
}

@Test func multiplePathsAreVisibleAndBrokenOutputIsNotAnOutage() throws {
    #expect(Network.parse("format error") == nil)
    var state = Snapshot()
    state.update(try read(sample + "\ntcp4 10.1.1.1:3340<->192.0.2.3:443,en0,Established,10,20,", 10))
    #expect(state.gpt.routes == [.vpn, .other("en0")])
    let unknown = sample + "\nunknown\ntcp4 10.1.1.1:3340<->192.0.2.3:443,en0,Established,10,20,"
    state.update(try read(unknown, 12))
    #expect(state.gpt.routes == [.vpn])
}

@Test func connectTimeIgnoresPartialAndFailedRecords() {
    let line = "2026-12-27 21:38:00,114 CONNECT example.test:443 via KKTun"
    let partial = "2026-12-27 22:00:00,002 CONNECT example.test:443"
    #expect(Sampler.lastConnect(in: partial) == nil)
    #expect(Sampler.lastConnect(in: line) != nil)
    #expect(Sampler.lastConnect(in: line + "\n" + partial) == Sampler.lastConnect(in: line))
}

@Test func verifiedIdleDoesNotEraseWireBytesOrDiluteANewTransfer() throws {
    let idle = sample.split(separator: "\n").filter { !$0.contains("127.0.0.1:500") }.joined(separator: "\n")
    var state = Snapshot()
    state.update(try read(idle, 10))
    var active = try read(sample.replacingOccurrences(of: "900000", with: "960000"), 70)
    active.idleInstants = Array(stride(from: 14.0, through: 66.0, by: 4))
    state.update(active)
    #expect(state.wire.total == Bytes(down: 60_000, up: 60_000))
    #expect(state.wire.rate == Bytes(down: 1_000, up: 1_000))
    #expect(state.bridge.rate == Bytes(down: 50, up: 25))
    #expect(state.bridge.history.count == 15)
    #expect(state.bridge.history.dropLast().allSatisfy { !$0.moving })
}

@Test func immediateClickAfterHoverPreservesHistoryAndDelta() throws {
    var state = Snapshot()
    state.update(try read(sample, 10))
    state.update(try read(sample, 12))
    let moved = sample.replacingOccurrences(of: "Established,100,200", with: "Established,200,600")
    state.update(try read(moved, 12.04))
    state.update(try read(moved, 14))
    #expect(state.bridge.history.count == 2)
    #expect(state.bridge.total == Bytes(down: 400, up: 100))
    #expect(state.bridge.rate == Bytes(down: 200, up: 50))
}

@Test func exactVPNNameWinsOverOtherConnectedServices() {
    let other = "* (Connected) 11111111-2222-3333-4444-555555555555 VPN (test) \"kk-proxy-backup\""
    let matched = "  (Disconnected) 12345678-2222-3333-4444-555555555555 VPN (test) \"kk-proxy\""
    #expect(Sampler.serviceID(in: other) == nil)
    #expect(Sampler.serviceID(in: other + "\n" + matched) == "12345678-2222-3333-4444-555555555555")
}

@Test func onlyLiveRunningProfileLabelsTheMatchingInterface() throws {
    let live = """
    {"schema":"kkproxy-local-status/v1","ok":true,"transport":"xpc","vpnStatus":"connected",
     "freshness":"live","runningProfileStatus":"running","runningProfile":{"remarks":"Wi-Fi → Demo A"}}
    """
    var input = try read(sample, 10)
    input.vpn.profile = try #require(KkProxyStatus.profileName(from: live))
    var state = Snapshot()
    state.update(input)
    #expect(state.gpt.describe(state) == "Wi-Fi → Demo A")
    input.vpn.device = "utun4"
    state.update(input)
    #expect(state.gpt.describe(state) == "Другой туннель · utun7")
    for (field, replacement) in [("live", "degraded"), ("running\"", "stale_session_record\""),
                                  ("connected", "disconnected"), ("Wi-Fi → Demo A", "—")] {
        #expect(KkProxyStatus.profileName(from: live.replacingOccurrences(of: field, with: replacement)) == nil)
    }
}

@Test func sameInterfaceDoesNotKeepOldNameAfterReconnectOrFailedRefresh() {
    let start = Date()
    let vpn = VPN.read(status: "Connected\n InterfaceName : utun7\n ConnectTime : 10")
    var cache = VPNProfileCache()
    let first = cache.resolve(vpn, at: start) { "Demo A" }
    let cached = cache.resolve(vpn, at: start.addingTimeInterval(2)) { Issue.record("Extra probe"); return nil }
    #expect(first.profile == "Demo A" && cached == first)
    let next = VPN.read(status: "Connected\n ConnectTime : 15\n InterfaceName : utun7")
    let fresh = cache.resolve(next, at: start.addingTimeInterval(5)) { "Demo B" }
    #expect(fresh.profile == "Demo B")
    let expired = cache.resolve(next, at: start.addingTimeInterval(16)) { nil }
    #expect(expired.profile.isEmpty)
}

private func counters(_ down: Int64, _ up: Int64, started: Int64 = 123) -> ProxyCounters {
    ProxyCounters(version: 1, pid: 8, startedAtMs: started,
                  socks: .init(accepted: 4, active: 0, uploadBytes: up, downloadBytes: down))
}

@Test func nativeBytesIncludeShortSessionsAndNeverAddSocketEstimates() throws {
    var state = Snapshot()
    var first = try read(sample, 10)
    first.counters = counters(50_000, 2_000)
    state.update(first)
    #expect(state.clients == 0 && state.bridge.rate == Bytes())
    #expect(state.bridge.total == Bytes(down: 50_000, up: 2_000))
    let update = Sample(network: Network(), instant: 14, counters: counters(115_536, 3_000), countersOnly: true)
    state.update(update)
    #expect(state.ready && state.active && state.gpt.routes == [.vpn])
    #expect(state.bridge.rate == Bytes(down: 16_384, up: 250))
    var next = try read(sample.replacingOccurrences(of: "Established,100,200", with: "Established,300,500"), 16)
    next.counters = update.counters
    next.idleInstants = [14]
    state.update(next)
    #expect(!state.active && state.bridge.total == Bytes(down: 115_536, up: 3_000))
    #expect(state.bridge.history.count == 2)
}

@Test func restartFallbackAndWakeNeverCountOldTotalsAsNewTraffic() throws {
    var state = Snapshot()
    var s = try read(sample, 1)
    s.counters = counters(100, 200)
    state.update(s)
    s.instant = 5
    s.counters = counters(80_000, 90_000, started: 456)
    state.update(s)
    #expect(state.bridge.rate == Bytes() && state.bridge.total.down == 80_000)
    s.instant = 250
    s.counters = counters(90_000, 91_000, started: 456)
    state.update(s)
    #expect(state.bridge.rate == Bytes() && state.bridge.total.down == 90_000)
    s.instant = 254
    s.counters = nil
    state.update(s)
    #expect(state.bridge.rate == Bytes() && state.bridge.total == Bytes())
    s.instant = 258
    s.counters = counters(100_000, 92_000, started: 456)
    state.update(s)
    #expect(state.bridge.rate == Bytes() && state.bridge.total.down == 100_000)
}

@Test func foreignOrCorruptSnapshotDoesNotReplaceMeter() {
    let line = #"{"version":1,"pid":8,"startedAtMs":123,"socks":{"accepted":1,"active":0,"downloadBytes":1337,"uploadBytes":42}}"#
    #expect(ProxyCounters.decode(Data(line.utf8), pid: 8)?.bytes == Bytes(down: 1337, up: 42))
    #expect(ProxyCounters.decode(Data(line.utf8), pid: 7) == nil)
    #expect(ProxyCounters.decode(Data(line.replacingOccurrences(of: "1337", with: "-1").utf8), pid: 8) == nil)
    #expect(ProxyCounters.decode(Data(line.dropLast().utf8), pid: 8) == nil)
}

@Test func unconnectedQuinnSocketUsesPeerAndCountsFromKKTun() throws {
    let rows = sample.replacingOccurrences(of: "100.64.42.2:5555<->100.64.42.13:4433", with: "*:5555<->*:*")
    var s = try read(rows.replacingOccurrences(of: "kktun-rs.8", with: "other.7,,,123,321,\nudp4 *:5555<->*:*,utun0,,123,321,\nkktun-rs.8"), 2)
    s.hosts = ["100.64.42.13": "gateway.example"]
    s.counters = counters(64, 32)
    s.counters?.quic = .init(peer: "100.64.42.13:4433", localPort: 5555, uploadBytes: 3100, downloadBytes: 5200)
    var state = Snapshot()
    state.update(s)
    #expect(state.endpoint == "100.64.42.13:4433" && state.host == "gateway.example")
    #expect(state.transport == "QUIC" && state.device == "utun1")
    #expect(state.wire.total == Bytes(down: 5200, up: 3100) && state.bridge.total.down == 64)
    s.instant += 2
    s.counters?.quic = .init(peer: "100.64.42.13:4433", localPort: 6666, uploadBytes: 8800, downloadBytes: 9200)
    state.update(s)
    #expect(state.device.isEmpty && state.wire.rate == Bytes() && !state.active)
}

@Test func procArgs2ParserExtractsArgumentsAndHandlesEmptyAndCorruptBuffers() throws {
    var raw = [UInt8]()
    var argc: Int32 = 3
    withUnsafeBytes(of: &argc) { raw.append(contentsOf: $0) }
    raw.append(contentsOf: "/usr/bin/kktun-rs".utf8)
    raw.append(contentsOf: [0, 0, 0, 0]) // exec_path NUL + alignment padding
    raw.append(contentsOf: "kktun-rs".utf8); raw.append(0)
    raw.append(0) // empty argv[1]
    raw.append(contentsOf: "127.0.0.1:10819".utf8); raw.append(0)
    raw.append(contentsOf: "PATH=/usr/bin".utf8); raw.append(0)

    #expect(ProcessImage.parseProcArgs2(raw[...]) == ["kktun-rs", "", "127.0.0.1:10819"])
    #expect(ProcessImage.parseProcArgs2([0, 0, 0, 0][...]) == nil)
    #expect(ProcessImage.parseProcArgs2([1, 0][...]) == nil)
    let selfArgs = try #require(ProcessImage.arguments(pid: getpid()))
    #expect(!selfArgs.isEmpty)
}
