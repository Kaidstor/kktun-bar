import Foundation
import Network
import Darwin

enum BlockMode: String, Codable, CaseIterable {
    case off, noDirect = "no-direct", bridge = "bridge-only"
#if APP_STORE
    case monitor
#endif

    var title: String {
        switch self {
        case .off: "Выключена"
        case .noDirect: "Запрет прямого выхода"
        case .bridge: "Только KKTun"
#if APP_STORE
        case .monitor: "Наблюдение"
#endif
        }
    }
}

enum ChildBlock: String, Codable, CaseIterable {
    case inherit, noDirect = "no-direct", off
    var title: String {
        switch self {
        case .inherit: "Как у группы"
        case .noDirect: "Только запрет прямого выхода"
        case .off: "Без блокировки"
        }
    }
}

struct BlockRule: Equatable, Codable, Sendable {
    let group: String
    let processes: [String]
    // Older extensions reject the entire policy on an unknown mode. Monitoring is
    // encoded as an inactive rule with an optional flag that older readers ignore.
    private let restriction: BlockMode
    private let observe: Bool?
    var mode: BlockMode {
#if APP_STORE
        if observe == true && restriction == .off { return .monitor }
#endif
        return restriction
    }
    var children = ChildBlock.inherit
    var exceptions: [String] = []
    let allowedIPs: [String]?
    let allowLocal: Bool?
    private let compiledAllowedIPs: [IPNetwork]

    enum CodingKeys: String, CodingKey {
        case group, processes, restriction = "mode", observe, children, exceptions, allowedIPs, allowLocal
    }

    init(group: String, processes: [String], mode: BlockMode, children: ChildBlock = .inherit,
         exceptions: [String] = [], allowedIPs: [String] = [], allowLocal: Bool = false) {
        self.group = group
        self.processes = processes
#if APP_STORE
        self.restriction = mode == .monitor ? .off : mode
        self.observe = mode == .monitor ? true : nil
#else
        self.restriction = mode
        self.observe = nil
#endif
        self.children = children
        self.exceptions = exceptions
        self.allowedIPs = allowedIPs.isEmpty ? nil : allowedIPs
        self.allowLocal = allowLocal ? true : nil
        self.compiledAllowedIPs = allowedIPs.compactMap(IPNetwork.init)
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        group = try container.decode(String.self, forKey: .group)
        processes = try container.decode([String].self, forKey: .processes)
        restriction = try container.decode(BlockMode.self, forKey: .restriction)
        observe = try container.decodeIfPresent(Bool.self, forKey: .observe)
        children = try container.decode(ChildBlock.self, forKey: .children)
        exceptions = try container.decode([String].self, forKey: .exceptions)
        allowedIPs = try container.decodeIfPresent([String].self, forKey: .allowedIPs)
        allowLocal = try container.decodeIfPresent(Bool.self, forKey: .allowLocal)
        compiledAllowedIPs = (allowedIPs ?? []).compactMap(IPNetwork.init)
    }

    static func == (lhs: BlockRule, rhs: BlockRule) -> Bool {
        lhs.group == rhs.group &&
        lhs.processes == rhs.processes &&
        lhs.restriction == rhs.restriction &&
        lhs.observe == rhs.observe &&
        lhs.children == rhs.children &&
        lhs.exceptions == rhs.exceptions &&
        lhs.allowedIPs == rhs.allowedIPs &&
        lhs.allowLocal == rhs.allowLocal
    }

    func permits(_ address: CanonicalIP) -> Bool {
        if allowLocal == true && IPNetwork.local.contains(where: { $0.includes(address) }) { return true }
        return compiledAllowedIPs.contains(where: { $0.includes(address) })
    }

    func permits(_ address: Data) -> Bool {
        guard let ip = CanonicalIP(exactBytes: address) else { return false }
        return permits(ip)
    }

    func effectiveMode(chain: [String]) -> BlockMode {
        guard mode != .off, let index = chain.firstIndex(where: processes.contains) else { return .off }
        if index == 0 { return mode }
        if chain.prefix(index).contains(where: exceptions.contains) { return .off }
        switch children {
        case .inherit: return mode
        case .noDirect: return .noDirect
        case .off: return .off
        }
    }
}

struct MatchedRule: Sendable {
    let index: Int
    let mode: BlockMode
}

struct RuleMatch: Sendable {
    let group: String
    let mode: BlockMode
}

struct BlockPolicy: Codable, Equatable, Sendable {
    let uid: uid_t
    let versions: String
    var rules: [BlockRule]

    func matchedRules(for chain: [String]) -> [MatchedRule] {
        var matched = [MatchedRule]()
        for (index, rule) in rules.enumerated() {
            let mode = rule.effectiveMode(chain: chain)
            if mode != .off { matched.append(MatchedRule(index: index, mode: mode)) }
        }
        return matched
    }

    func match(_ matched: [MatchedRule], destination: CanonicalIP?) -> RuleMatch? {
        var result: RuleMatch?
        for entry in matched {
            let rule = rules[entry.index]
            if let destination, rule.permits(destination) { continue }
            if entry.mode == .bridge { return RuleMatch(group: rule.group, mode: entry.mode) }
            if entry.mode == .noDirect { result = RuleMatch(group: rule.group, mode: entry.mode) }
#if APP_STORE
            if entry.mode == .monitor && result == nil { result = RuleMatch(group: rule.group, mode: entry.mode) }
#endif
        }
        return result
    }

    func match(_ chain: [String], destination: Data? = nil) -> (group: String, mode: BlockMode)? {
        let ip = destination.flatMap(CanonicalIP.init(exactBytes:))
        var result: (String, BlockMode)?
        for rule in rules {
            let mode = rule.effectiveMode(chain: chain)
            if mode == .off { continue }
            if let ip, rule.permits(ip) { continue }
            if mode == .bridge { return (rule.group, mode) }
            if mode == .noDirect { result = (rule.group, mode) }
#if APP_STORE
            if mode == .monitor && result == nil { result = (rule.group, mode) }
#endif
        }
        return result
    }
}

enum BlockReason: String, Codable, Sendable {
    case notBridge, unknownTarget, missingSource, unboundSource, interfacesUnavailable, unmappedSource, outsideTunnel

    var title: String {
        switch self {
        case .notBridge: "Соединение в обход моста KKTun"
        case .unknownTarget: "Адрес назначения ещё неизвестен"
        case .missingSource: "macOS не сообщила локальный адрес"
        case .unboundSource: "VPN не подтверждён · адрес не задан"
        case .interfacesUnavailable: "Недоступен список сетевых интерфейсов"
        case .unmappedSource: "Не найден интерфейс локального адреса"
        case .outsideTunnel: "Локальный адрес используется вне VPN"
        }
    }
}

enum InterfaceBinding: Sendable, Equatable {
    case utun, outsideTunnel
}

struct InterfaceTable: Sendable {
    let addresses: [CanonicalIP: InterfaceBinding]
    let available: Bool

    init(addresses: [CanonicalIP: InterfaceBinding], available: Bool) {
        self.addresses = addresses
        self.available = available
    }

    init(interfaces: UnsafeMutablePointer<ifaddrs>?) {
        var map = [CanonicalIP: InterfaceBinding]()
        var next = interfaces
        while let item = next?.pointee {
            next = item.ifa_next
            guard item.ifa_flags & UInt32(IFF_UP) != 0, let sa = item.ifa_addr,
                  let ip = CanonicalIP(sockaddr: sa) else { continue }
            let isUtun = item.ifa_name != nil && strncmp(item.ifa_name, "utun", 4) == 0
            if isUtun {
                if map[ip] == nil { map[ip] = .utun }
            } else {
                map[ip] = .outsideTunnel
            }
        }
        self.addresses = map
        self.available = true
    }

    static func read() -> Self {
        var entries: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&entries) == 0 else { return Self(addresses: [:], available: false) }
        defer { freeifaddrs(entries) }
        return Self(interfaces: entries)
    }

    func tunnelDenial(for source: CanonicalIP) -> BlockReason? {
        guard available else { return .interfacesUnavailable }
        switch addresses[source] {
        case .utun: return nil
        case .outsideTunnel: return .outsideTunnel
        case nil: return .unmappedSource
        }
    }
}

final class InterfaceCache: @unchecked Sendable {
    private static let ttlNsec: UInt64 = 500_000_000
    private let lock = NSLock()
    private var table: InterfaceTable?
    private var expiresNsec: UInt64 = 0
    private var generation: UInt64 = 0

    func invalidate() {
        lock.withLock {
            generation &+= 1
            table = nil
            expiresNsec = 0
        }
    }

    func snapshot() -> InterfaceTable {
        let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        let (cached, gen) = lock.withLock { () -> (InterfaceTable?, UInt64) in
            if let table, now < expiresNsec { return (table, generation) }
            return (nil, generation)
        }
        if let cached { return cached }
        let fresh = InterfaceTable.read()
        let storedAt = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        lock.withLock {
            if generation == gen {
                table = fresh
                expiresNsec = storedAt &+ Self.ttlNsec
            }
        }
        return fresh
    }

    func tunnelDenial(for source: CanonicalIP) -> BlockReason? {
        snapshot().tunnelDenial(for: source)
    }
}

struct SocketTarget: Sendable {
    let address: CanonicalIP?
    let port: Int?
    let tcp: Bool

    init(address: CanonicalIP?, port: Int?, tcp: Bool) {
        self.address = address
        self.port = port
        self.tcp = tcp
    }

    init(host: String?, port: Int?, tcp: Bool) {
        self.address = host.flatMap(CanonicalIP.init(string:))
        self.port = port
        self.tcp = tcp
    }

    static func canonical(_ host: String) -> Data? {
        CanonicalIP(string: host)?.data
    }

    func denial(_ mode: BlockMode, source: @autoclosure () -> CanonicalIP?,
                interfaces: InterfaceCache? = nil) -> BlockReason? {
        guard mode == .bridge || mode == .noDirect else { return nil }
        guard let address, let port, (1...65535).contains(port) else { return .unknownTarget }
        if mode == .bridge {
            return tcp && address.isBridgeLoopback && (port == 10819 || port == 10820) ? nil : .notBridge
        }
        return address.isLoopback ? nil : Self.tunnelDenial(source(), interfaces: interfaces)
    }

    func denial(_ mode: BlockMode, source: @autoclosure () -> String?) -> BlockReason? {
        denial(mode, source: source().flatMap(CanonicalIP.init(string:)), interfaces: nil)
    }

    // NEFilterSocketFlow has no interface property. An unbound or shared source address is ambiguous.
    static func tunnelDenial(_ source: CanonicalIP?, interfaces: InterfaceCache?) -> BlockReason? {
        guard let source else { return .missingSource }
        guard !source.isZero else { return .unboundSource }
        if let interfaces { return interfaces.tunnelDenial(for: source) }
        return InterfaceTable.read().tunnelDenial(for: source)
    }

    static func tunnelDenial(_ source: Data, interfaces: UnsafeMutablePointer<ifaddrs>?) -> BlockReason? {
        guard let ip = CanonicalIP(exactBytes: source) else { return .unmappedSource }
        return InterfaceTable(interfaces: interfaces).tunnelDenial(for: ip)
    }
}
