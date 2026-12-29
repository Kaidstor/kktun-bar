import Foundation

struct Bytes: Equatable, Sendable, Codable {
    var down: Int64 = 0
    var up: Int64 = 0
    var moving: Bool { down > 0 || up > 0 }
    var reversed: Bytes { Bytes(down: up, up: down) }

    static func + (a: Bytes, b: Bytes) -> Bytes {
        Bytes(down: a.down + b.down, up: a.up + b.up)
    }

    func since(_ old: Bytes) -> Bytes {
        guard down >= old.down, up >= old.up else { return Bytes() }
        return Bytes(down: down - old.down, up: up - old.up)
    }

    func perSecond(_ seconds: Double) -> Bytes {
        Bytes(down: Int64((Double(down) / seconds).rounded()),
              up: Int64((Double(up) / seconds).rounded()))
    }

    static func format(_ value: Int64) -> String {
        var size = Double(value)
        var unit = 0
        while size >= 1024, unit < 3 { size /= 1024; unit += 1 }
        let number = String(format: size < 10 && unit > 0 ? "%.1f" : "%.0f", size)
        return number.replacingOccurrences(of: ".", with: ",") + " " + ["Б", "КБ", "МБ", "ГБ"][unit]
    }
}

struct Connection: Sendable {
    let process: String
    let pid: Int
    let transport: String
    let local: String
    let remote: String
    let device: String
    let state: String
    let bytes: Bytes
    var finished = false

    var id: String { "\(pid)/\(transport)/\(local)/\(remote)/\(device)" }
    var established: Bool {
        state == "Established" || (finished && bytes.moving && remote != "*:*" && remote != "*.*") ||
            (transport.hasPrefix("udp") && remote != "*:*" && remote != "*.*")
    }
    var viaBridge: Bool { remote == "127.0.0.1:10820" || remote == "127.0.0.1:10819" }
}

struct Network: Sendable {
    enum Source: String, Sendable { case nstat, nettop }
    var owners = [Int: String]()
    var connections = [Connection]()
    var finished = [Connection]()
    var source = Source.nettop

    func listens(pid: Int?, port: Int) -> Bool {
        let address = "127.0.0.1:\(port)"
        return connections.contains { $0.pid == pid && $0.local == address && $0.state == "Listen" }
    }

    // nettop prefixes each block of sockets with process.pid, including processes
    // with no sockets. Never attribute rows after an unknown owner to the previous one.
    static func parse(_ output: String, allowed: Set<Int>? = nil) -> Network? {
        var result = Network()
        var owner: (String, Int)?
        var columns: [String: Int] = [:]
        for line in output.split(whereSeparator: \.isNewline) {
            let fields = line.split(separator: ",", omittingEmptySubsequences: false)
            let name = String(fields[0]).trimmingCharacters(in: .whitespaces)
            if name.isEmpty {
                owner = nil
                for (i, label) in fields.enumerated() where !label.isEmpty { columns[String(label)] = i }
                continue
            }
            guard (name.hasPrefix("tcp") || name.hasPrefix("udp")), name.contains("<->") else {
                owner = nil
                if let dot = name.lastIndex(of: "."), let pid = Int(name[name.index(after: dot)...]),
                   allowed?.contains(pid) ?? true {
                    let app = String(name[..<dot])
                    owner = (app, pid)
                    result.owners[pid] = app
                }
                continue
            }
            guard let (app, pid) = owner, let gap = name.firstIndex(of: " "),
                  let pair = name.range(of: "<->"), gap < pair.lowerBound else { continue }
            func field(_ key: String) -> String {
                guard let i = columns[key], i < fields.count else { return "" }
                return String(fields[i])
            }
            result.connections.append(Connection(
                process: app, pid: pid, transport: String(name[..<gap]),
                local: String(name[name.index(after: gap)..<pair.lowerBound]),
                remote: String(name[pair.upperBound...]), device: field("interface"),
                state: field("state"),
                bytes: Bytes(down: Int64(field("bytes_in")) ?? 0, up: Int64(field("bytes_out")) ?? 0)
            ))
        }
        guard ["bytes_in", "bytes_out", "state", "interface"].allSatisfy({ columns[$0] != nil })
        else { return nil }
        return result
    }
}

struct Meter: Sendable {
    struct Point: Codable {
        let at: Date
        let seconds: Double
        let bytesPerSecond: Bytes
    }

    static let historyLimit = 36
    var rate = Bytes()
    var total = Bytes()
    var points = [Point]()
    var history: [Bytes] { points.map(\.bytesPerSecond) }
    var lastActivity: Date?
    private var previous = [String: Bytes]()
    private var closedBytes = Bytes()
    private var when: TimeInterval?
    private var baseline = Bytes()

    mutating func updateCounters(_ bytes: Bytes, at now: TimeInterval, date: Date) {
        total = bytes
        if let when, (0..<0.1).contains(now - when) { return }
        defer { baseline = bytes; when = now }
        guard let when, (0.1...16).contains(now - when),
              bytes.down >= baseline.down, bytes.up >= baseline.up else {
            points = []
            rate = Bytes()
            return
        }
        record(bytes.since(baseline), seconds: now - when, date: date)
    }

    mutating func update(_ rows: [Connection], at now: TimeInterval, date: Date, reverse: Bool = false,
                         afterIdle: Bool = false) {
        let seconds = now - (when ?? now)
        // A rapid refresh can consume a one-shot close event before the next rate sample.
        for row in rows where row.finished {
            closedBytes = closedBytes + row.bytes.since(previous.removeValue(forKey: row.id) ?? Bytes())
        }
        if when != nil, (0..<0.1).contains(seconds) { return }
        let current = Dictionary(rows.lazy.filter { !$0.finished }.map { ($0.id, $0.bytes) },
                                 uniquingKeysWith: { _, last in last })
        defer {
            previous = current
            closedBytes = Bytes()
            when = now
        }
        guard seconds >= 0.1, seconds <= (afterIdle ? 76 : 16) else {
            rate = Bytes()
            points = []
            return
        }
        // A disappearing TCP socket must not subtract its lifetime traffic from
        // the others. The first snapshot is a baseline, never a burst.
        let delta = current.reduce(closedBytes) { sum, entry in
            sum + entry.value.since(previous[entry.key] ?? Bytes())
        }
        let measured = reverse ? delta.reversed : delta
        total = total + measured
        record(measured, seconds: seconds, date: date)
    }

    private mutating func record(_ measured: Bytes, seconds: Double, date: Date) {
        if measured.moving { lastActivity = date }
        rate = measured.perSecond(seconds)
        points.append(Point(at: date, seconds: seconds, bytesPerSecond: rate))
        if points.count > Self.historyLimit { points.removeFirst(points.count - Self.historyLimit) }
    }
}

struct VPN: Sendable, Equatable {
    var device = ""
    var connectTime: Int?
    var profile = ""

    static func read(status: String) -> VPN {
        guard status.split(whereSeparator: \.isNewline).first == "Connected" else { return VPN() }
        var vpn = VPN()
        for line in status.split(whereSeparator: \.isNewline) {
            let words = line.split(whereSeparator: \.isWhitespace)
            guard words.count == 3 else { continue }
            if words[0] == "InterfaceName", words[2].hasPrefix("utun"), vpn.device.isEmpty {
                vpn.device = String(words[2])
            }
            if words[0] == "ConnectTime" { vpn.connectTime = Int(words[2]) }
        }
        return vpn.device.isEmpty ? VPN() : vpn
    }
}

enum Route: Hashable, Sendable {
    case http, socks, vpn, other(String)
    static func detect(_ c: Connection, vpn: VPN) -> Route {
        if c.viaBridge { return c.remote.hasSuffix(":10820") ? .http : .socks }
        if !vpn.device.isEmpty && c.device == vpn.device { return .vpn }
        return .other(c.device)
    }

    var name: String {
        switch self {
        case .http: "HTTP 10820"
        case .socks: "SOCKS 10819"
        case .vpn: "KkProxy"
        case .other(let device): device.isEmpty ? "Неизвестно" : device
        }
    }

    var code: String {
        switch self {
        case .http: "http"
        case .socks: "socks"
        case .vpn: "kkproxy"
        case .other(let device): device.isEmpty ? "unknown" : device
        }
    }

    func title(in state: Snapshot) -> String {
        if case .other(let device) = self, let service = state.tunnelNames[device] {
            return "\(service) · \(device)"
        }
        return name
    }

    func matches(_ expected: Expectation, vpn: VPN) -> Bool? {
        if case .other(let device) = self {
            if device.isEmpty { return nil }
            if expected == .kkproxy && device.hasPrefix("utun") && vpn.device.isEmpty { return nil }
            if expected == .direct {
                if device.hasPrefix("en") { return true }
                return device.hasPrefix("utun") || device == "lo0" ? false : nil
            }
        }
        switch expected {
        case .any: return true
        case .bridge: return self == .http || self == .socks
        case .http: return self == .http
        case .socks: return self == .socks
        case .kkproxy: return self == .vpn
        case .direct: return false
        }
    }
}

enum Observation: String, Codable {
    case disabled, noData, notObserved, noConnections, unknown, observed, match, mismatch
}

struct Provider: Sendable, Identifiable {
    var group: WatchGroup
    var id: String { group.name }
    var sampled = false
    var running = false
    var count = 0
    var routes = Set<Route>()
    var meter = Meter()

    mutating func update(_ sample: Sample) {
        sampled = true
        running = sample.network.owners.values.contains { group.processes.contains($0) }
        // NStat may supply a longer name than the process table used to select this PID.
        let filter: (Connection) -> Bool = { [group] row in
            group.matches(row, owner: sample.network.owners[row.pid])
        }
        let rows = sample.network.connections.filter(filter)
        count = rows.count
        routes = Set(rows.map { Route.detect($0, vpn: sample.vpn) })
        meter.update(rows + sample.network.finished.filter(filter), at: sample.instant, date: sample.date,
                     afterIdle: !sample.idleInstants.isEmpty)
    }

    func observation(_ state: Snapshot) -> Observation {
        guard group.enabled else { return .disabled }
        guard sampled, state.problem == nil else { return .noData }
        guard running else { return .notObserved }
        guard !routes.isEmpty else { return .noConnections }
        let checks = routes.map { $0.matches(group.expected, vpn: state.vpn) }
        if checks.contains(false) { return .mismatch }
        if checks.contains(nil) { return .unknown }
        return group.expected == .any ? .observed : .match
    }

    func warning(_ state: Snapshot) -> String? {
        guard observation(state) == .mismatch else { return nil }
        let actual = routes.map { $0.title(in: state) }.sorted().joined(separator: " + ")
        return "Ожидали \(group.expected.title), видим \(actual)"
    }

    func describe(_ state: Snapshot) -> String {
        if !group.enabled { return "Слежение отключено" }
        if !sampled || state.problem != nil { return "Нет данных" }
        if !running { return "Процесс не виден в выборке" }
        if routes.isEmpty { return "Нет открытых соединений" }
        if routes.count > 1 { return routes.map { $0.title(in: state) }.sorted().joined(separator: " + ") }
        switch routes.first {
        case .http: return "HTTP 10820 → SOCKS 10819 → KKTun"
        case .socks: return "SOCKS 10819 → KKTun"
        case .vpn: return state.vpn.profile.isEmpty ? "KkProxy · профиль неизвестен" : state.vpn.profile
        case .other(let device):
            if device.isEmpty { return "Маршрут неизвестен" }
            if let service = state.tunnelNames[device] { return "\(service) · \(device)" }
            return device.hasPrefix("utun") ? "Другой туннель · \(device)" : "Через \(device) · вне моста"
        case nil: return "Нет соединений"
        }
    }
}

struct Sample: Sendable {
    var network: Network
    var httpPID: Int?
    var socksPID: Int?
    var vpn = VPN()
    var hosts = [String: String]()
    var lastConnect: Date?
    var date = Date()
    var instant = ProcessInfo.processInfo.systemUptime
    var counterTime: (date: Date, instant: TimeInterval)?
    var idleInstants = [TimeInterval]()
    var counters: ProxyCounters?
    var countersOnly = false
    var scope: AuditScope?
    var tunnelNames = [String: String]()
}

struct Snapshot: Sendable {
    var tunnelNames = [String: String]()
    var date: Date?
    var source = Network.Source.nettop
    var counterDate: Date?
    var lastConnect: Date?
    var httpPID: Int?
    var socksPID: Int?
    var http = false
    var socks = false
    var endpoint = ""
    var transport = ""
    var device = ""
    var host = ""
    var clients = 0
    var bridge = Meter()
    var counters: ProxyCounters?
    var wire = Meter()
    var providers = WatchConfig().groups.map { Provider(group: $0) }
    var audit = ProxyAudit()
    var auditing: Bool { audit.enabled && providers.contains { $0.group.enabled } }
    var auditStatus: AuditReport { audit.report(history: false, problem: problem) }
    var enabled: [Provider] { providers.filter(\.group.enabled) }
    func panelGroups(showInactive: Bool) -> [Provider] {
        enabled.filter { showInactive || $0.running || $0.count > 0 }
    }
    var warnings: [String] {
        var result = enabled.compactMap { p in p.warning(self).map { "\(p.group.name) · \($0)" } }
        let report = auditStatus
        if report.alerts > 0 || report.issue != nil { result.append("Контроль обхода · \(report.message)") }
        return result
    }

    mutating func configure(_ config: WatchConfig, change: WatchChange? = nil) {
        audit.configure(enabled: config.auditEnabled, replacing: providers.map(\.group), with: config.groups)
        providers = config.groups.map { group in
            let oldName = change?.rename == group.name ? change?.name ?? group.name : group.name
            guard group.enabled, var previous = providers.first(where: {
                $0.group.enabled && $0.group.name.lowercased() == oldName.lowercased()
            }), previous.group.sameFilter(as: group) else { return Provider(group: group) }
            previous.group = group
            return previous
        }
    }
    var vpn = VPN()
    var problem: String?
    var ready: Bool { http && socks && problem == nil }
    var canStream: Bool { ready || (auditing && date != nil && problem == nil) }

    func bridgeIssue(exitFailed: Bool) -> String? {
        if let problem { return problem }
        guard date != nil else { return nil }
        var issues = [String]()
        if !http {
            issues.append(httpPID == nil ? "HTTP-прокси не запущен" : "Порт HTTP 10820 недоступен")
        }
        if !socks {
            issues.append(socksPID == nil ? "KKTun не запущен" : "Порт SOCKS 10819 недоступен")
        }
        if !issues.isEmpty { return issues.joined(separator: "\n") }
        return exitFailed ? "Не удалось проверить выход через мост" : nil
    }

    var active: Bool {
        bridge.rate.moving || (counters == nil && (lastConnect.map { connected in
            guard let date else { return false }
            return abs(date.timeIntervalSince(connected)) < 5 && wire.rate.moving
        } ?? false))
    }

    mutating func update(_ sample: Sample) {
        let measured = sample.counterTime ?? (date: sample.date, instant: sample.instant)
        counterDate = measured.date
        lastConnect = sample.lastConnect
        let newSource = counters?.startedAtMs != sample.counters?.startedAtMs || counters?.pid != sample.counters?.pid
        if newSource {
            bridge = Meter()
        }
        if newSource || counters?.quic?.peer != sample.counters?.quic?.peer ||
            counters?.quic?.localPort != sample.counters?.quic?.localPort { wire = Meter() }
        counters = sample.counters
        if let counters {
            clients = counters.socks.active
            bridge.updateCounters(counters.bytes, at: measured.instant, date: measured.date)
            if let quic = counters.quic {
                wire.updateCounters(quic.bytes, at: measured.instant, date: measured.date)
            }
            if sample.countersOnly { return }
        }
        date = sample.date
        source = sample.network.source
        problem = nil
        vpn = sample.vpn
        tunnelNames = sample.tunnelNames
        httpPID = sample.httpPID
        socksPID = sample.socksPID
        let all = sample.network.connections
        http = sample.network.listens(pid: httpPID, port: 10820)
        socks = sample.network.listens(pid: socksPID, port: 10819)
        if counters == nil {
            let local = all.filter { $0.pid == socksPID && $0.local == "127.0.0.1:10819" && $0.established }
            clients = local.count
            // Only SOCKS was idle. QUIC and provider counters span the entire interval.
            for instant in sample.idleInstants {
                bridge.update([], at: instant, date: sample.date.addingTimeInterval(instant - sample.instant))
            }
            bridge.update(local, at: sample.instant, date: sample.date, reverse: true)
        }
        let targets: Set<String>
        if let quic = counters?.quic {
            // Quinn uses sendto on macOS, so nettop may only show *:PORT <-> *:*.
            targets = [quic.peer]
            transport = "QUIC"
            device = all.first {
                $0.pid == socksPID && $0.transport.hasPrefix("udp") && $0.local.hasSuffix(":\(quic.localPort)")
            }?.device ?? ""
        } else {
            let rows = all.filter { $0.pid == socksPID && $0.established && !$0.remote.hasPrefix("127.") && $0.remote != "*:*" }
            wire.update(rows, at: sample.instant, date: sample.date, afterIdle: !sample.idleInstants.isEmpty)
            targets = Set(rows.map(\.remote))
            transport = Set(rows.map { $0.transport.hasPrefix("udp") ? ($0.remote.hasSuffix(":4433") ? "QUIC" : "UDP") : "TCP" }).sorted().joined(separator: " + ")
            device = Set(rows.map(\.device)).sorted().joined(separator: ", ")
        }
        endpoint = targets.sorted().joined(separator: ", ")
        if targets.count == 1, let pos = endpoint.lastIndex(of: ":") {
            host = sample.hosts[String(endpoint[..<pos])] ?? ""
        } else { host = "" }
        for i in providers.indices where providers[i].group.enabled { providers[i].update(sample) }
        audit.read(sample, groups: enabled.map(\.group), http: http, socks: socks)
    }
}
