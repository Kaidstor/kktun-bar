import Foundation

enum FlowRoute: String, Codable, Sendable {
    case bridge = "Мост KKTun", local = "На этом Mac", tunnel = "Туннель"
    case outside = "Вне туннеля", unknown = "Путь не определён"
}

struct FlowEntry: Codable, Equatable, Identifiable, Sendable {
    let id: UUID
    let group: String
    let process: String
    let port: Int?
    var route: FlowRoute
    var started = Date()
    var inbound: UInt64 = 0
    var outbound: UInt64 = 0
    var closed = false
}

struct FlowJournal {
    private(set) var entries = [FlowEntry]()

    func contains(_ id: UUID) -> Bool { entries.contains { $0.id == id } }

    mutating func insert(_ entry: FlowEntry) {
        guard !contains(entry.id) else { return }
        if entries.count >= 128 { entries.removeFirst() }
        entries.append(entry)
    }

    mutating func update(_ id: UUID, route: FlowRoute, inbound: UInt64, outbound: UInt64, closed: Bool) {
        guard let i = entries.firstIndex(where: { $0.id == id }), !entries[i].closed else { return }
        // Statistics and the close report both contain cumulative counts.
        entries[i].inbound = max(inbound, entries[i].inbound)
        entries[i].outbound = max(outbound, entries[i].outbound)
        if route != .unknown { entries[i].route = route }
        entries[i].closed = closed
    }
}

extension SocketTarget {
    func route(source: @autoclosure () -> CanonicalIP?, interfaces: InterfaceCache? = nil) -> FlowRoute {
        guard let address, let port, (1...65535).contains(port) else { return .unknown }
        if tcp && address.isBridgeLoopback && (port == 10819 || port == 10820) { return .bridge }
        if address.isLoopback { return .local }
        switch Self.tunnelDenial(source(), interfaces: interfaces) {
        case nil: return .tunnel
        case .outsideTunnel: return .outside
        default: return .unknown
        }
    }

    func route(source: String?) -> FlowRoute {
        route(source: source.flatMap(CanonicalIP.init(string:)), interfaces: nil)
    }
}
