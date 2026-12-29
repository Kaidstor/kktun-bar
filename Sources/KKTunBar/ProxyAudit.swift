import Foundation

struct AuditTotal: Codable {
    let group: String
    let route: AuditRoute
    var vpnName: String?
    var title: String { vpnName ?? route.title }
    var active = 0
    var connections = 0
    var bytes = Bytes()
}

struct AuditFlow: Identifiable, Codable {
    enum Reason: String, Codable { case direct, mixed, unexpectedRoute }

    let id: Int
    let group: String
    let root: String
    let rootPID: Int
    let process: String
    let pid: Int
    let transport: String
    let address: String
    let port: Int
    let device: String
    let route: AuditRoute
    var vpnName: String?
    var routeTitle: String { vpnName ?? route.title }
    let expected: Expectation
    var hostname: String?
    var nameSource: String?
    let firstSeen: Date
    var lastSeen: Date
    var bytes = Bytes()
    var active = true
    private(set) var alert = false
    private(set) var reason: Reason?
    private(set) var ignoredBy: String?

    mutating func classify(usedBridge: Bool) {
        let publicVPN = vpnName != nil && SocketDestination.isPublic(address) == true
        if route == .direct && expected != .direct {
            reason = .direct
        } else if (route == .kkproxy || publicVPN) && expected == .any && usedBridge {
            reason = .mixed
        } else if route.deviation(expected: expected, port: port) || (vpnName != nil && expected != .any) {
            reason = .unexpectedRoute
        }
    }

    mutating func apply(_ group: WatchGroup, childNames: [String], dns: [String: Set<String>],
                        matches: inout [String: Bool]) {
        ignoredBy = nil
        alert = false
        guard let reason else { return }
        let domains = group.ignoreDomains ?? []
        if group.ignoreIPs != nil || !domains.isEmpty, let ip = AuditDestination.ip(address) {
            if group.ignoreIPs?.contains(ip) == true { ignoredBy = "ip:" + ip }
            if let hostname {
                if ignoredBy == nil, let name = AuditDestination.domain(hostname), domains.contains(name) {
                    ignoredBy = "domain:" + name
                }
            } else {
                // A later DNS rotation must not change which closed connections were exceptions.
                matches = matches.filter { domains.contains($0.key) }
                for name in domains where active || matches[name] == nil {
                    if let addresses = dns[name], !addresses.isEmpty {
                        matches[name] = addresses.contains(ip)
                    } else {
                        matches[name] = nil
                    }
                }
                if ignoredBy == nil, let name = domains.first(where: { matches[$0] == true }) {
                    ignoredBy = "dns:" + name
                }
            }
        } else {
            matches.removeAll()
        }
        if ignoredBy == nil && pid != rootPID {
            if let ignored = group.ignoreChildProcesses?.first(where: { $0 == process || childNames.contains($0) }) {
                ignoredBy = "process:" + ignored
            } else if group.auditChildren == ChildAlerts.none {
                ignoredBy = "children"
            } else if group.auditChildren == .directOnly && reason != .direct {
                ignoredBy = "direct-only"
            }
        }
        if ignoredBy == nil && expected == .any {
            if reason == .mixed && group.auditMixed == .allow { ignoredBy = "mixed" }
            if reason == .direct && group.auditDirect == .allow { ignoredBy = "direct" }
        }
        alert = ignoredBy == nil
    }

    var explanation: String? {
        if let ignoredBy {
            switch ignoredBy {
            case "children": return "Без тревоги · дочерние процессы"
            case "direct-only": return "Для дочерних учитывается только прямой выход"
            case "mixed": return "Мост и VPN разрешены вместе"
            case "direct": return "Прямой выход разрешён"
            default:
                let value = ignoredValue
                if ignoredBy.hasPrefix("dns:") { return "Исключение по IP из DNS · " + value }
                if ignoredBy.hasPrefix("ip:") { return "Исключение по IP · " + value }
                if ignoredBy.hasPrefix("domain:") { return "Исключение по домену · " + value }
                return "Исключение · " + value
            }
        }
        return switch reason {
        case .direct: "Публичный адрес вне туннеля"
        case .mixed: "Через VPN в обход моста, который использует \(root)"
        case .unexpectedRoute: "Ожидали \(expected.title)"
        case nil: nil
        }
    }

    private var ignoredValue: String { String((ignoredBy ?? "").drop { $0 != ":" }.dropFirst()) }

    var destinationException: String? {
        guard let ignoredBy, ["ip:", "domain:", "dns:"].contains(where: ignoredBy.hasPrefix) else { return nil }
        return ignoredValue
    }

    var canResolve: Bool {
        (route == .direct || alert) && hostname == nil &&
        SocketDestination.isPublic(address) == true
    }

    var origin: String { pid == rootPID ? process : "\(root) → \(process)" }
    var target: String {
        let host = hostname ?? (address.contains(":") ? "[\(address)]" : address)
        return "\(host):\(port)"
    }
}

struct AuditReport: Codable {
    let enabled: Bool
    var sampledAt: Date?
    var issue: String?
    var processes = [String: Int]()
    var children = [String: Int]()
    var totals = [AuditTotal]()
    var alerts = 0
    var latestAlert: AuditFlow?
    var history: [AuditFlow]?

    var message: String {
        if !enabled { return "Контроль обхода выключен" }
        if let issue { return issue }
        if sampledAt == nil { return "Ждём первый замер" }
        if let alert = latestAlert {
            let path = alert.reason == .mixed ? "VPN мимо моста" :
                (alert.route == .direct ? "напрямую" : alert.routeTitle)
            return (alert.active ? "" : "Было · ") + "\(alert.origin) · \(path) · \(alert.device)"
        }
        if processes.isEmpty { return "Нет наблюдаемых процессов" }
        if !totals.contains(where: { $0.active > 0 && $0.route != .local }) { return "Нет внешних соединений" }
        if totals.contains(where: { $0.active > 0 && ($0.route == .unknown || ($0.route == .otherTunnel && $0.vpnName == nil)) }) {
            return "Есть неопределённые маршруты"
        }
        if totals.contains(where: { $0.active > 0 && $0.route == .direct }) { return "Есть разрешённый прямой выход" }
        return "Нет предупреждений по правилам"
    }
}

struct ProxyAudit: Sendable {
    private struct Key: Hashable {
        let group: String
        let route: AuditRoute
        let vpnName: String?
    }

    private struct Socket: Hashable {
        let group: String
        let root: Int
        let started: Int64
        let id: String
    }

    private struct Prior {
        let counters: Bytes
        var flow: AuditFlow
        let childNames: [String]
        var matches = [String: Bool]()
    }

    private(set) var enabled = false
    private(set) var sampledAt: Date?
    private(set) var issue: String?
    private var processes = [String: Int]()
    private var children = [String: Int]()
    private var sampledGroups = Set<String>()
    private var bridgedRoots = Set<AuditOwner.Root>()
    private var totals = [Key: AuditTotal]()
    private var active = [Socket: Prior]()
    private var closed = [Prior]()
    private var incidents = [Prior]()
    private(set) var dns = [String: Set<String>]()
    private var serial = 0

    mutating func updateDNS(_ answers: [String: Set<String>], groups: [WatchGroup]) {
        guard enabled, answers != dns else { return }
        dns = answers
        configure(enabled: true, replacing: groups, with: groups)
    }

    mutating func configure(enabled: Bool, replacing groups: [WatchGroup], with next: [WatchGroup]) {
        guard enabled == self.enabled else { self = Self(enabled: enabled); return }
        guard enabled else { return }
        let keep = Set(next.filter { group in
            group.enabled && groups.contains { old in
                old.enabled && old.name == group.name && old.expected == group.expected &&
                Set(old.processes) == Set(group.processes)
            }
        }.map(\.name))
        let byName = Dictionary(uniqueKeysWithValues: next.filter { keep.contains($0.name) }.map { ($0.name, $0) })
        func reapply(_ prior: Prior) -> Prior? {
            guard let group = byName[prior.flow.group] else { return nil }
            var updated = prior
            updated.flow.apply(group, childNames: prior.childNames, dns: dns, matches: &updated.matches)
            return updated
        }
        active = active.compactMapValues(reapply)
        totals = totals.filter { keep.contains($0.key.group) }
        let archive = (incidents + closed).compactMap(reapply).sorted {
            ($0.flow.lastSeen, $0.flow.id) < ($1.flow.lastSeen, $1.flow.id)
        }
        incidents = Array(archive.filter(\.flow.alert).suffix(128))
        closed = Array(archive.filter { !$0.flow.alert }.suffix(128))
        processes = processes.filter { keep.contains($0.key) }
        children = children.filter { keep.contains($0.key) }
        sampledGroups.formIntersection(keep)
        bridgedRoots = bridgedRoots.filter { keep.contains($0.group) }
    }

    mutating func clear() { self = Self(enabled: enabled) }

    private mutating func archive(_ old: Prior) {
        var prior = old
        prior.flow.active = false
        if prior.flow.alert { incidents.append(prior) }
        else { closed.append(prior) }
    }

    mutating func read(_ sample: Sample, groups: [WatchGroup], http: Bool, socks: Bool) {
        guard enabled, !sample.countersOnly else { return }
        guard let scope = sample.scope, scope.error == nil else {
            issue = sample.scope?.error ?? "Нет данных о процессах"
            return
        }
        let contiguous = issue == nil && (sampledAt.map { (0...16).contains(sample.date.timeIntervalSince($0)) } ?? false)
        issue = nil
        processes.removeAll(keepingCapacity: true)
        children.removeAll(keepingCapacity: true)
        for (pid, owners) in scope.owners {
            for owner in owners {
                processes[owner.group, default: 0] += 1
                if owner.rootPID != pid { children[owner.group, default: 0] += 1 }
            }
        }
        let byName = Dictionary(uniqueKeysWithValues: groups.map { ($0.name, $0) })
        // nettop may list a helper's VPN socket before its parent's connection to the bridge.
        bridgedRoots.formIntersection(scope.owners.values.joined().map(\.identity))
        let rows = contiguous ? sample.network.finished + sample.network.connections : sample.network.connections
        for row in rows where row.established && row.viaBridge {
            guard row.remote == "127.0.0.1:10820" ? http : socks, let owners = scope.owners[row.pid] else { continue }
            bridgedRoots.formUnion(owners.map(\.identity))
        }
        var next = [Socket: Prior]()
        for key in totals.keys { totals[key]?.active = 0 }
        for row in rows where row.established {
            guard let owners = scope.owners[row.pid], let destination = SocketDestination(row) else { continue }
            let route = destination.route(row, scope: scope, vpn: sample.vpn, http: http, socks: socks)
            let vpnName = route == .otherTunnel ? sample.tunnelNames[row.device] : nil
            let overlayName = route == .homeKai ? scope.homeHosts[destination.host] : nil
            let hostname = overlayName ?? scope.hostnames[destination.host]
            for owner in owners {
                guard let group = byName[owner.group] else { continue }
                let key = Key(group: owner.group, route: route, vpnName: vpnName)
                let socket = Socket(group: owner.group, root: owner.rootPID, started: owner.started,
                                    id: "\(row.pid)/\(row.transport)/\(row.local)/\(row.remote)")
                guard next[socket] == nil else { continue }
                var total = totals[key] ?? AuditTotal(group: owner.group, route: route, vpnName: vpnName)
                let previous = active.removeValue(forKey: socket)
                var flow: AuditFlow
                let delta: Bytes
                if let previous, contiguous, previous.flow.route == route, previous.flow.device == row.device,
                   previous.flow.vpnName == vpnName,
                   row.bytes.down >= previous.counters.down, row.bytes.up >= previous.counters.up {
                    flow = previous.flow
                    flow.lastSeen = sample.date
                    delta = row.bytes.since(previous.counters)
                } else {
                    if let previous { archive(previous) }
                    serial += 1
                    total.connections += 1
                    let process = scope.names[row.pid] == ClaudeCode.name ? ClaudeCode.name : row.process
                    flow = AuditFlow(id: serial, group: owner.group, root: owner.root, rootPID: owner.rootPID,
                                     process: process, pid: row.pid, transport: row.transport,
                                     address: destination.host, port: destination.port, device: row.device,
                                     route: route, vpnName: vpnName, expected: group.expected, hostname: hostname,
                                     nameSource: hostname == nil ? nil : (overlayName == nil ? "hosts" : "homeKai"),
                                     firstSeen: sample.date, lastSeen: sample.date)
                    // The initial snapshot and a change of route must not charge lifetime bytes to the new route.
                    delta = contiguous && previous == nil && sampledGroups.contains(owner.group) ? row.bytes : Bytes()
                }
                total.bytes = total.bytes + delta
                flow.classify(usedBridge: bridgedRoots.contains(owner.identity))
                flow.bytes = flow.bytes + delta
                var prior = Prior(counters: row.bytes, flow: flow, childNames: owner.childNames)
                prior.flow.apply(group, childNames: owner.childNames, dns: dns, matches: &prior.matches)
                if row.finished {
                    archive(prior)
                } else {
                    total.active += 1
                    next[socket] = prior
                }
                totals[key] = total
            }
        }
        for previous in active.values { archive(previous) }
        if incidents.count > 128 { incidents.removeFirst(incidents.count - 128) }
        if closed.count > 128 { closed.removeFirst(closed.count - 128) }
        active = next
        sampledGroups = Set(byName.keys)
        sampledAt = sample.date
    }

    func report(history: Bool, problem: String?) -> AuditReport {
        guard enabled else { return AuditReport(enabled: false) }
        var result = AuditReport(enabled: true, sampledAt: sampledAt, issue: problem ?? issue,
                                 processes: processes, children: children)
        result.totals = totals.values.sorted { ($0.group, $0.route.rawValue, $0.title) < ($1.group, $1.route.rawValue, $1.title) }
        let current = active.values.map(\.flow)
        let alerts = current.filter(\.alert) + incidents.map(\.flow)
        result.alerts = alerts.count
        result.latestAlert = alerts.max { ($0.lastSeen, $0.id) < ($1.lastSeen, $1.id) }
        if history {
            let recent = (current + incidents.map(\.flow) + closed.map(\.flow)).sorted { ($0.lastSeen, $0.id) > ($1.lastSeen, $1.id) }
            let priority = recent.filter(\.alert).prefix(128)
            let rest = recent.filter { !$0.alert }.prefix(128)
            result.history = (Array(priority) + Array(rest)).sorted { ($0.lastSeen, $0.id) > ($1.lastSeen, $1.id) }
        }
        return result
    }
}
