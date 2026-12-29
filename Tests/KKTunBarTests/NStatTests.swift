import Foundation
import Darwin
import Testing
@testable import KKTunBar

private func store<T: FixedWidthInteger>(_ x: T, at offset: Int, in data: inout Data) {
    withUnsafeBytes(of: x) { data.replaceSubrange(offset..<(offset + $0.count), with: $0) }
}

private func complete(_ flags: UInt16 = 0) -> Data {
    var data = Data(count: 16)
    store(UInt64(77), at: 0, in: &data)
    store(UInt16(16), at: 12, in: &data)
    store(flags, at: 14, in: &data)
    return data
}

private func update(id: UInt64 = 10, pid: UInt32 = 55, down: UInt64 = 10, up: UInt64 = 20,
                    state: UInt32 = 4, closed: Bool = false, udp: Bool = false,
                    ifIndex: UInt32 = 0) -> Data {
    var data = Data(count: 512)
    store(UInt32(10006), at: 8, in: &data)
    store(UInt16(data.count), at: 12, in: &data)
    store(UInt16(closed ? 4 : 0), at: 14, in: &data)
    store(id, at: 16, in: &data)
    store(down, at: 40, in: &data)
    store(up, at: 56, in: &data)
    store(UInt32(udp ? 4 : 2), at: 144, in: &data)
    store(ifIndex, at: udp ? 264 : 224, in: &data)
    if !udp { store(state, at: 228, in: &data) }
    store(pid, at: udp ? 280 : 268, in: &data)
    let name = udp ? 284 : 348
    data.replaceSubrange(name..<(name+3), with: "agy".utf8)
    let local = udp ? 208 : 276
    for i in [local, local+28] {
        data[i+1] = UInt8(udp ? AF_INET6 : AF_INET)
        store(UInt16(i == local ? 50000 : udp ? 443 : 10820).bigEndian, at: i+2, in: &data)
        if udp { data[i+23] = 1 }
        else { data[i+4] = 127; data[i+7] = 1 }
    }
    return data
}

private func decode(_ data: Data, retired: inout Set<UInt64>) throws -> Network {
    var batch = NStatBatch(allowed: [55])
    let reply = try (data + complete()).withUnsafeBytes { try batch.receive($0, context: 77) }
    try #require(reply == .complete)
    return batch.network(names: [55:"agy"], includeClosures: true, retired: &retired)
}

@Test func nativeReadsAllFragmentsAndFiltersOtherProcesses() throws {
    var batch = NStatBatch(allowed: [55])
    let first = update() + update(id: 20, pid: 56) + complete(2)
    let a = try first.withUnsafeBytes { try batch.receive($0, context: 77) }
    #expect(a == .continuation)
    let second = update(id: 30, udp: true) + complete()
    let b = try second.withUnsafeBytes { try batch.receive($0, context: 77) }
    #expect(b == .complete)
    var retired = Set<UInt64>()
    let rows = batch.network(names: [:], includeClosures: true, retired: &retired).connections
    #expect(rows.count == 2)
    #expect(rows.allSatisfy { $0.pid == 55 && $0.process == "agy" })
    let udp = try #require(rows.first { $0.transport == "udp6" })
    #expect(SocketDestination(udp)?.host == "::1")
    #expect(SocketDestination(udp)?.port == 443)
    #expect(rows.contains { $0.viaBridge })
}

@Test func malformedNativeResponsesAreNotPublished() {
    var wrong = update()
    store(UInt32(88), at: 144, in: &wrong)
    for data in [Data(update().prefix(24)), complete() + Data([0]), wrong, Data(repeating: 0, count: 16)] {
        var batch = NStatBatch(allowed: [55])
        #expect(throws: NStatError.self) {
            _ = try data.withUnsafeBytes { try batch.receive($0, context: 77) }
        }
    }
    var batch = NStatBatch(allowed: [55])
    #expect(throws: NStatError.self) {
        _ = try complete().withUnsafeBytes { try batch.receive($0, context: 78) }
    }
}

@Test func nativeFinalBytesCountOnceWithoutLeavingAnActiveConnection() throws {
    var s = Snapshot()
    s.configure(WatchConfig(groups: [.gemini], audit: true))
    let owner = AuditOwner(group: "Gemini", root: "agy", rootPID: 55, rootStarted: 2, started: 2)
    var retired = Set<UInt64>()
    func take(_ data: Data, at t: Double) throws {
        var net = try decode(data, retired: &retired)
        net.connections.append(Connection(process: "relay", pid: 11, transport: "tcp4",
                                           local: "127.0.0.1:10820", remote: "*:*", device: "lo0",
                                           state: "Listen", bytes: Bytes()))
        s.update(Sample(network: net, httpPID: 11, date: Date(timeIntervalSince1970: t),
                        instant: t, scope: AuditScope(owners: [55:[owner]])))
    }
    try take(update(), at: 1)
    try take(update(down: 10, up: 70, state: 9), at: 2)
    #expect(s.providers[0].count == 1)
    try take(update(down: 44, up: 70, state: 10), at: 2.5)
    #expect(s.providers[0].count == 0)
    try take(update(down: 44, up: 70, state: 0, closed: true), at: 3)
    try take(update(id: 20, down: 4096, up: 8192, closed: true), at: 3.03)
    try take(Data(), at: 4)
    let report = s.audit.report(history: true, problem: nil)
    #expect(report.totals.first?.active == 0)
    #expect(report.totals.first?.connections == 2)
    #expect(report.totals.first?.bytes == Bytes(down: 4130, up: 8242))
    #expect(report.history?.count == 2)
    #expect(s.providers[0].count == 0 && s.providers[0].routes.isEmpty)
    #expect(s.providers[0].meter.total == Bytes(down: 4130, up: 8242))
    #expect(ControlReply.report(s, issue: nil, history: false).apps?.first?.traffic?.source == "nstat")
}

@Test func processFilterUsesTheSameNameAsTheProcessTree() throws {
    var data = update()
    let full = "Google Chrome Helper"
    data.replaceSubrange(348..<(348 + full.utf8.count), with: full.utf8)
    var batch = NStatBatch(allowed: [55])
    _ = try (data + complete()).withUnsafeBytes { try batch.receive($0, context: 77) }
    var retired = Set<UInt64>()
    let name = "Google Chrome He"
    let net = batch.network(names: [55: name], includeClosures: true, retired: &retired)
    var provider = Provider(group: WatchGroup(name: "App", processes: [name]))
    provider.update(Sample(network: net))
    #expect(provider.running && provider.count == 1)
    #expect(net.connections.first?.process == full)
}

@Test func nativeDoesNotInheritAnInterfaceForAnUnknownIndex() throws {
    let loopback = if_nametoindex("lo0")
    try #require(loopback != 0)
    let payload = update(id: 1, ifIndex: loopback) + update(id: 2, udp: true, ifIndex: .max)
        + update(id: 3, udp: true, ifIndex: loopback) + update(id: 4, ifIndex: 0)
    var retired = Set<UInt64>()
    let net = try decode(payload, retired: &retired)
    #expect(net.connections.map(\.device).sorted() == ["", "", "lo0", "lo0"])
}

@Test func nativeDeadlineStillAppliesToAlreadyQueuedDatagrams() throws {
    var fds: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0)
    defer { close(fds[0]); close(fds[1]) }
    try #require(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0)
    let ready = [UInt8](1...20)
    let written = ready.withUnsafeBytes { send(fds[1], $0.baseAddress, $0.count, 0) }
    try #require(written == ready.count)
    var buffer = [UInt8](repeating: 0, count: 32)
    #expect(throws: NStatError.incomplete) {
        _ = try NStatClient.receivePacket(fd: fds[0], into: &buffer, deadline: 0)
    }
    let count = try NStatClient.receivePacket(fd: fds[0], into: &buffer,
                                              deadline: ProcessInfo.processInfo.systemUptime + 0.5)
    #expect(Array(buffer[..<count]) == ready)
}
