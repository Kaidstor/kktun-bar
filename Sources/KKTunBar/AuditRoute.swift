import Foundation
import Network

struct SocketDestination {
    let host: String
    let port: Int

    init?(_ row: Connection) {
        // nettop writes IPv6 as fe80::1%en0.443 and wildcard UDP peers as *.*.
        let separator: Character = row.transport.hasSuffix("6") && !row.remote.contains("]:") ? "." : ":"
        guard let split = row.remote.lastIndex(of: separator),
              let number = Int(row.remote[row.remote.index(after: split)...]), (1...65535).contains(number)
        else { return nil }
        let address = row.remote[..<split].prefix { $0 != "%" }.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !address.isEmpty && address != "*" else { return nil }
        host = address
        port = number
    }

    private static func ipv4(_ ip: [UInt8]) -> Bool {
        let a = ip[0], b = ip[1], c = ip[2]
        return !(a == 0 || a == 10 || a == 127 || a >= 224 ||
                 (a == 100 && (64...127).contains(b)) || (a == 169 && b == 254) ||
                 (a == 172 && (16...31).contains(b)) ||
                 (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) ||
                 (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
                 (a == 203 && b == 0 && c == 113))
    }

    static func isPublic(_ host: String) -> Bool? {
        if let v4 = IPv4Address(host) { return Self.ipv4(Array(v4.rawValue)) }
        guard let v6 = IPv6Address(host) else { return nil }
        let bytes = Array(v6.rawValue)
        if bytes.prefix(10).allSatisfy({ $0 == 0 }), bytes[10] == 255, bytes[11] == 255 {
            return Self.ipv4(Array(bytes.suffix(4)))
        }
        return bytes[0] & 0xe0 == 0x20 && !bytes.starts(with: [0x20, 1, 0x0d, 0xb8])
            && !bytes.starts(with: [0x3f, 0xff, 0])
    }

    func route(_ row: Connection, scope: AuditScope, vpn: VPN, http: Bool, socks: Bool) -> AuditRoute {
        if row.viaBridge {
            return (port == 10820 ? http : socks) ? .bridge : .unknown
        }
        if row.device == "lo0" || host.hasPrefix("127.") || host == "::1" { return .local }
        guard !row.device.isEmpty else { return .unknown }
        if row.device == scope.homeDevice { return .homeKai }
        if row.device == vpn.device { return .kkproxy }
        if row.device.hasPrefix("utun") { return .otherTunnel }
        guard let isPublic = Self.isPublic(host) else { return .unknown }
        if !isPublic { return .privateNetwork }
        if row.device.hasPrefix("en"), Int(row.device.dropFirst(2)) != nil { return .direct }
        return .unknown
    }
}

enum AuditRoute: String, CaseIterable, Codable {
    case direct, bridge, kkproxy, homeKai, otherTunnel, privateNetwork, local, unknown

    var title: String {
        switch self {
        case .direct: "Напрямую"
        case .bridge: "Мост KKTun"
        case .kkproxy: "KkProxy"
        case .homeKai: "Home Kai"
        case .otherTunnel: "Другой туннель"
        case .privateNetwork: "Частная сеть"
        case .local: "На этом Mac"
        case .unknown: "Не определено"
        }
    }

    func deviation(expected: Expectation, port: Int) -> Bool {
        switch self {
        case .direct: expected != .direct
        case .bridge: ![.any, .bridge, port == 10820 ? .http : .socks].contains(expected)
        case .kkproxy: expected != .any && expected != .kkproxy
        default: false
        }
    }
}
