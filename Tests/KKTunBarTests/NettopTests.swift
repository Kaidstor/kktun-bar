import Darwin
import Foundation
import Testing
@testable import KKTunBar

private let header = ",interface,state,bytes_in,bytes_out,\r\n"
private let first = header + "app.42,,,11,22,\r\ntcp4 127.0.0.1:5000<->127.0.0.1:10820,lo0,Established,11,22,\r\n"

@Test func nettopSeparatesFramesAcrossArbitraryReads() throws {
    let now = Date()
    for split in 1..<header.utf8.count {
        var reader = NettopFrames()
        for byte in first.utf8 {
            let frame = try reader.append(Data([byte]), at: now, instant: 10)
            #expect(frame == nil)
        }
        let partial = try reader.append(Data(header.utf8.prefix(split)), at: now, instant: 10)
        #expect(partial == nil)
        let second = String(decoding: header.utf8.dropFirst(split), as: UTF8.self) + "other.41,,,0,0,\r\n"
        let frame = try reader.append(Data(second.utf8), at: now.addingTimeInterval(1), instant: 11)
        let one = try #require(frame)
        #expect(one.data == Data(first.utf8))
        #expect(one.date == now && one.instant == 10)
        let next = try reader.append(Data(header.utf8), at: now.addingTimeInterval(2), instant: 12)
        let two = try #require(next)
        #expect(Network.parse(String(decoding: two.data, as: UTF8.self))?.owners == [41: "other"])
    }
}

@Test func terminalNewlineExpansionKeepsTheLastSocket() throws {
    let now = Date()
    var reader = NettopFrames()
    _ = try reader.append(Data((first.dropLast() + "\r\r").utf8), at: now, instant: 10)
    let frame = try reader.append(Data(("\n" + header).utf8), at: now.addingTimeInterval(1), instant: 11)
    let data = try #require(frame?.data)
    let network = try #require(Network.parse(String(decoding: data, as: UTF8.self)))
    #expect(network.connections.map(\.pid) == [42])
    #expect(network.connections.first?.bytes == Bytes(down: 11, up: 22))
}

@Test func nettopRejectsDamagedOrLateFrames() throws {
    let now = Date()
    for invalid in [",interface,bytes_out,\n", "tcp4 truncated\n", header + header] {
        var reader = NettopFrames()
        _ = try reader.append(Data(first.utf8), at: now, instant: 0)
        #expect(throws: NettopFrames.Failure.self) {
            _ = try reader.append(Data(invalid.utf8), at: now.addingTimeInterval(1), instant: 1)
        }
    }
    var reader = NettopFrames()
    _ = try reader.append(Data(first.utf8), at: now, instant: 0)
    #expect(throws: NettopFrames.Failure.self) {
        _ = try reader.append(Data(header.utf8), at: now.addingTimeInterval(90), instant: 1)
    }
    var overflow = NettopFrames()
    #expect(throws: NettopFrames.Failure.self) {
        _ = try overflow.append(Data(repeating: 65, count: 2 * 1024 * 1024 + 1))
    }
}

@Test func delayedFramesDoNotInflateLiveBridgeRate() {
    var snapshot = Snapshot()
    var sample = Sample(network: Network())
    let now = Date()
    for i in [0, 1] {
        sample.date = now.addingTimeInterval(Double(i))
        sample.instant = Double(i)
        sample.counterTime = (now.addingTimeInterval(Double(i * 2)), Double(i * 2))
        sample.counters = ProxyCounters(version: 1, pid: 7, startedAtMs: 42, socks: .init(
            accepted: 1, active: 1, uploadBytes: 0, downloadBytes: Int64(i * 200)))
        snapshot.update(sample)
    }
    #expect(snapshot.counterDate == now.addingTimeInterval(2))
    #expect(snapshot.date == now.addingTimeInterval(1))
    #expect(snapshot.bridge.rate.down == 100)
}

@Test func idleProbeReadsBeyondFirstBuffer() throws {
    var descriptors = [Int32]()
    defer { for fd in descriptors { close(fd) } }
    for _ in 0..<72 {
        let fd = open("/dev/null", O_RDONLY)
        try #require(fd >= 0)
        descriptors.append(fd)
    }
    let found = try #require(IdleProbe.descriptors(pid: getpid()))
    #expect(Set(descriptors).isSubset(of: Set(found.map(\.proc_fd))))
}

@Test func nettopParseHandlesFilteredUTF8EdgeCases() throws {
    let raw = [
        " \t,bytes_out,extra,interface,bytes_in,state",
        "skip.1,,,0,0",
        "tcp4 127.0.0.1:4000<->192.0.2.1.42,en0,x,en0,99,Established",
        "  \u{00A0}Привет App.v2.42\u{200B} ,0,0,0,0,0",
        "tcp4<->malformed,0,x,en0,1,Established",
        "  tcp4 127.0.0.1:5000<->192.0.2.1:443  ,22,x,utun3,11,Established",
        "unknown",
        "tcp4 127.0.0.1:5001<->192.0.2.2:443,44,x,en0,33,Established",
        "tcp<proxy>.7,,,0,0",
        "udp6 [::1]:5353<->[::1]:443,88,x,lo0,77,"
    ].joined(separator: "\r\n") + "\r"

    let filtered = try #require(Network.parse(raw, allowed: [7, 42]))
    #expect(filtered.owners == [42: "Привет App.v2", 7: "tcp<proxy>"])
    #expect(filtered.connections.map(\.id) == [
        "42/tcp4/127.0.0.1:5000/192.0.2.1:443/utun3",
        "7/udp6/[::1]:5353/[::1]:443/lo0"
    ])
    #expect(filtered.connections.map(\.bytes) == [Bytes(down: 11, up: 22), Bytes(down: 77, up: 88)])
    #expect(filtered.connections.map(\.state) == ["Established", ""])

    let emptyAllowed = try #require(Network.parse(raw, allowed: []))
    #expect(emptyAllowed.owners.isEmpty && emptyAllowed.connections.isEmpty)
    #expect(Network.parse(" ,interface,state,bytes_in\r\n", allowed: []) == nil)

    let all = try #require(Network.parse(raw, allowed: nil))
    #expect(all.owners == [1: "skip", 42: "Привет App.v2", 7: "tcp<proxy>"])
    #expect(all.connections.count == 3)
}
