import Foundation
import Testing
@testable import KKTunBar

@Test func lateReportsDoNotReopenConnectionsOrReplaceADeterminedPath() throws {
    let id = UUID()
    var ledger = FlowJournal()
    ledger.insert(FlowEntry(id: id, group: "Tool", process: "curl", port: 443, route: .unknown))
    ledger.update(id, route: .tunnel, inbound: 770, outbound: 133, closed: false)
    ledger.update(id, route: .unknown, inbound: 810, outbound: 0, closed: true)
    ledger.update(id, route: .outside, inbound: 1100, outbound: 155, closed: false)
    let item = try #require(ledger.entries.first)
    #expect(item.closed && item.route == .tunnel && item.inbound == 810 && item.outbound == 133)
    for _ in 0..<128 {
        ledger.insert(FlowEntry(id: UUID(), group: "Tool", process: "curl", port: 443, route: .unknown))
    }
    ledger.update(id, route: .outside, inbound: 2000, outbound: 500, closed: true)
    #expect(ledger.entries.count == 128 && !ledger.contains(id))
}

@Test func unboundIsNeitherTunnelNorPublicEgress() {
    #expect(SocketTarget(host: "1.1.1.1", port: 443, tcp: true).route(source: "0.0.0.0") == .unknown)
    #expect(SocketTarget(host: "127.0.0.1", port: 10820, tcp: false).route(source: nil) == .local)
    #expect(SocketTarget(host: "::ffff:127.0.0.1", port: 10819, tcp: true).route(source: nil) == .bridge)
}
