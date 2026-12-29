import Foundation
import SystemConfiguration

struct TunnelNames {
    private var services: [(String, SCNetworkConnection)] = []
    private var lastScan = Date.distantPast
    private var unresolved = Set<String>()

    private static func discover() -> [(String, SCNetworkConnection)] {
        guard let preferences = SCPreferencesCreate(nil, "KKTun Bar" as CFString, nil),
              let all = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] else { return [] }
        return all.compactMap { service in
            guard let interface = SCNetworkServiceGetInterface(service),
                  let type = SCNetworkInterfaceGetInterfaceType(interface) as String?,
                  ["VPN", "PPP", "IPSec"].contains(type),
                  let id = SCNetworkServiceGetServiceID(service),
                  let name = (SCNetworkServiceGetName(service) as String?)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !name.isEmpty, name.utf8.count <= 256, name.rangeOfCharacter(from: .controlCharacters) == nil,
                  let connection = SCNetworkConnectionCreateWithServiceID(nil, id, nil, nil) else { return nil }
            return (name, connection)
        }
    }

    mutating func resolve(_ devices: Set<String>, at now: Date) -> [String: String] {
        guard !devices.isEmpty else { return [:] }
        let age = now.timeIntervalSince(lastScan)
        if !(0..<60).contains(age) || (age >= 5 && !devices.isDisjoint(with: unresolved)) {
            services = Self.discover()
            lastScan = now
        }
        // A reconnected VPN can inherit another service's utun number. Only cache service handles.
        var matches: [String: Set<String>] = [:]
        for (name, connection) in services where SCNetworkConnectionGetStatus(connection) == .connected {
            guard let info = SCNetworkConnectionCopyExtendedStatus(connection) as? [String: Any] else { continue }
            for family in ["IPv4", "IPv6"] {
                if let device = (info[family] as? [String: Any])?["InterfaceName"] as? String,
                   devices.contains(device) {
                    matches[device, default: []].insert(name)
                }
            }
        }
        let result = matches.compactMapValues { $0.count == 1 ? $0.first : nil }
        unresolved = devices.subtracting(result.keys)
        return result
    }
}
