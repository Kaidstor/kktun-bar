import Foundation

struct AuditTotal: Codable {
    let group: String
    let route: AuditRoute
    var vpnName: String?
    var title: String { vpnName ?? route.title }
    var active = 0
    var connections = 0
    var bytes = Bytes()

    fileprivate mutating func record(delta: Bytes, isNew: Bool, isActive: Bool) {
        if isNew { connections += 1 }
        if isActive { active += 1 }
        bytes = bytes + delta
    }
}

struct AuditPolicy {
    let group: WatchGroup
    let rules: [AuditRule]
    let domains: Set<String>
    let needsIP: Bool

    init(_ group: WatchGroup) {
        self.group = group
        rules = group.rules
        domains = Set(group.auditDomains)
        needsIP = group.ignoreIPs != nil || !domains.isEmpty || rules.contains { $0.ip != nil }
    }
}

struct AuditFlow: Identifiable, Codable {
    enum Reason: String, Codable, CaseIterable { case direct, mixed, unexpectedRoute }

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
    var thread: T3Thread?
    let firstSeen: Date
    var lastSeen: Date
    var bytes = Bytes()
    var active = true
    private(set) var alert = false
    private(set) var reason: Reason?
    private(set) var ignoredBy: String?

    mutating func classify(usedBridge: Bool) {
        if route == .direct && expected != .direct {
            reason = .direct
        } else if expected == .any && usedBridge &&
                  (route == .kkproxy || (vpnName != nil && SocketDestination.isPublic(address) == true)) {
            reason = .mixed
        } else if route.deviation(expected: expected, port: port) || (vpnName != nil && expected != .any) {
            reason = .unexpectedRoute
        }
    }

    mutating func apply(_ policy: AuditPolicy, childNames: [String], dns: [String: Set<String>],
                        matches: inout [String: Bool]) {
        ignoredBy = nil
        alert = false
        guard let reason else { return }
        let group = policy.group
        let domains = policy.domains
        let canonicalIP = policy.needsIP ? AuditDestination.ip(address) : nil
        let canonicalName = domains.isEmpty ? nil : hostname.flatMap(AuditDestination.domain)
        if let ip = canonicalIP {
            if group.ignoreIPs?.contains(ip) == true { ignoredBy = "ip:" + ip }
            if hostname != nil {
                if ignoredBy == nil, let name = canonicalName, group.ignoreDomains?.contains(name) == true {
                    ignoredBy = "domain:" + name
                }
            } else {
                // A later DNS rotation must not change which closed connections were exceptions.
                for name in domains where active || matches[name] == nil {
                    if let addresses = dns[name], !addresses.isEmpty {
                        matches[name] = addresses.contains(ip)
                    } else {
                        matches[name] = nil
                    }
                }
                if ignoredBy == nil, let name = group.ignoreDomains?.first(where: { matches[$0] == true }) {
                    ignoredBy = "dns:" + name
                }
            }
        } else if !matches.isEmpty {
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
        if ignoredBy == nil, let index = policy.rules.firstIndex(where: {
            $0.matches(self, canonicalIP: canonicalIP, hostname: canonicalName, dnsMatches: matches)
        }) {
            ignoredBy = "rule:\(index + 1)"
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
                if ignoredBy.hasPrefix("rule:") { return "Составное исключение №" + value }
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

    var ruleIndex: Int? {
        guard ignoredBy?.hasPrefix("rule:") == true, let number = Int(ignoredValue), number > 0 else { return nil }
        return number - 1
    }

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
        let pid: Int
        let root: Int
        let started: Int64
        let local: String
        let remote: String
        let transport: String
        let group: String
    }

    private struct Prior {
        var counters: Bytes
        var flow: AuditFlow
        var childNames: [String]
        var matches = [String: Bool]()
        var seen: UInt64 = 0

        func continues(_ row: Connection, route: AuditRoute, vpnName: String?) -> Bool {
            flow.route == route && flow.device == row.device && flow.vpnName == vpnName &&
                row.bytes.down >= counters.down && row.bytes.up >= counters.up
        }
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
    private var tick: UInt64 = 0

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
        let byName = Dictionary(uniqueKeysWithValues: next.filter { keep.contains($0.name) }.map { ($0.name, AuditPolicy($0)) })
        func reapply(_ prior: Prior) -> Prior? {
            guard let policy = byName[prior.flow.group] else { return nil }
            var updated = prior
            if !prior.matches.isEmpty { updated.matches = prior.matches.filter { policy.domains.contains($0.key) } }
            updated.flow.apply(policy, childNames: prior.childNames, dns: dns, matches: &updated.matches)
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
        let byName = Dictionary(uniqueKeysWithValues: groups.map { ($0.name, AuditPolicy($0)) })
        let finished = contiguous ? sample.network.finished : []
        let batches = [finished, sample.network.connections]
        // A helper's VPN socket can precede its parent's connection to the bridge.
        if !bridgedRoots.isEmpty {
            bridgedRoots.formIntersection(scope.owners.values.joined().lazy.map(\.identity))
        }
        if http || socks {
            for rows in batches {
                for row in rows where row.established && row.viaBridge {
                    guard row.remote == "127.0.0.1:10820" ? http : socks,
                          let owners = scope.owners[row.pid] else { continue }
                    for owner in owners { bridgedRoots.insert(owner.identity) }
                }
            }
        }

        tick &+= 1
        var live = 0
        for index in totals.indices { totals.values[index].active = 0 }
        // Finish the old socket first. A new one may reuse the same addresses in this sample.
        for rows in batches {
            for row in rows where row.established {
                guard let owners = scope.owners[row.pid], let destination = SocketDestination(row) else { continue }
                let route = destination.route(row, scope: scope, vpn: sample.vpn, http: http, socks: socks)
                let vpnName = route == .otherTunnel ? sample.tunnelNames[row.device] : nil
                for owner in owners {
                    guard let policy = byName[owner.group] else { continue }
                    let socket = Socket(pid: row.pid, root: owner.rootPID, started: owner.started,
                                        local: row.local, remote: row.remote,
                                        transport: row.transport, group: owner.group)
                    let slot = active.index(forKey: socket)
                    if let slot, active.values[slot].seen == tick { continue }
                    func record(_ prior: inout Prior, delta: Bytes) {
                        prior.seen = tick
                        prior.counters = row.bytes
                        prior.childNames = owner.childNames
                        prior.flow.lastSeen = sample.date
                        if prior.flow.thread == nil && owner.rootPID != row.pid { prior.flow.thread = scope.threads[row.pid] }
                        let usedBridge = policy.group.expected == .any && (route == .kkproxy || vpnName != nil) &&
                            !bridgedRoots.isEmpty && bridgedRoots.contains(owner.identity)
                        prior.flow.classify(usedBridge: usedBridge)
                        prior.flow.bytes = prior.flow.bytes + delta
                        prior.flow.apply(policy, childNames: prior.childNames, dns: dns, matches: &prior.matches)
                    }

                    let delta: Bytes
                    let isNew: Bool
                    if let slot, contiguous, active.values[slot].continues(row, route: route, vpnName: vpnName) {
                        isNew = false
                        delta = row.bytes.since(active.values[slot].counters)
                        record(&active.values[slot], delta: delta)
                        if row.finished { archive(active.remove(at: slot).value) }
                    } else {
                        isNew = true
                        if let slot {
                            let previous = row.finished ? active.remove(at: slot).value : active.values[slot]
                            archive(previous)
                        }
                        // A first sample, counter reset or route change is a new baseline.
                        delta = contiguous && slot == nil && sampledGroups.contains(owner.group) ? row.bytes : Bytes()
                        serial += 1
                        let overlay = route == .homeKai ? scope.homeHosts[destination.host] : nil
                        let hostname = overlay ?? scope.hostnames[destination.host]
                        let process = scope.names[row.pid] == ClaudeCode.name ? ClaudeCode.name : row.process
                        let flow = AuditFlow(id: serial, group: owner.group, root: owner.root, rootPID: owner.rootPID,
                                             process: process, pid: row.pid, transport: row.transport,
                                             address: destination.host, port: destination.port, device: row.device,
                                             route: route, vpnName: vpnName, expected: policy.group.expected, hostname: hostname,
                                             nameSource: hostname == nil ? nil : (overlay == nil ? "hosts" : "homeKai"),
                                             firstSeen: sample.date, lastSeen: sample.date)
                        var prior = Prior(counters: row.bytes, flow: flow, childNames: owner.childNames)
                        record(&prior, delta: delta)
                        if row.finished { archive(prior) }
                        else if let slot { active.values[slot] = prior }
                        else { active[socket] = prior }
                    }
                    if !row.finished { live += 1 }
                    let key = Key(group: owner.group, route: route, vpnName: vpnName)
                    totals[key, default: AuditTotal(group: owner.group, route: route, vpnName: vpnName)]
                        .record(delta: delta, isNew: isNew, isActive: !row.finished)
                }
            }
        }
        if live == 0 {
            for prior in active.values { archive(prior) }
            active.removeAll()
        } else if live < active.count {
            var stale = [Socket]()
            stale.reserveCapacity(active.count - live)
            for index in active.indices where active.values[index].seen != tick {
                stale.append(active.keys[index])
            }
            for socket in stale {
                if let prior = active.removeValue(forKey: socket) { archive(prior) }
            }
        }
        if incidents.count > 128 { incidents.removeFirst(incidents.count - 128) }
        if closed.count > 128 { closed.removeFirst(closed.count - 128) }
        sampledGroups.removeAll(keepingCapacity: true)
        for group in groups { sampledGroups.insert(group.name) }
        sampledAt = sample.date
    }

    func report(history: Bool, problem: String?) -> AuditReport {
        guard enabled else { return AuditReport(enabled: false) }
        var result = AuditReport(enabled: true, sampledAt: sampledAt, issue: problem ?? issue,
                                 processes: processes, children: children)
        result.totals = totals.values.sorted {
            if $0.group != $1.group { return $0.group < $1.group }
            if $0.route.rawValue != $1.route.rawValue { return $0.route.rawValue < $1.route.rawValue }
            return $0.title < $1.title
        }
        result.alerts = incidents.count
        var bestActive: Dictionary<Socket, Prior>.Index?
        var bestIncident: Int?
        var bestSeen = -Double.infinity
        var bestID = Int.min
        func newest(_ seen: TimeInterval, _ id: Int) -> Bool {
            guard seen > bestSeen || (seen == bestSeen && id > bestID) else { return false }
            bestSeen = seen
            bestID = id
            return true
        }
        for index in active.indices where active.values[index].flow.alert {
            result.alerts += 1
            if newest(active.values[index].flow.lastSeen.timeIntervalSinceReferenceDate, active.values[index].flow.id) {
                bestActive = index
            }
        }
        for index in incidents.indices {
            if newest(incidents[index].flow.lastSeen.timeIntervalSinceReferenceDate, incidents[index].flow.id) {
                bestIncident = index
            }
        }
        if let bestIncident { result.latestAlert = incidents[bestIncident].flow }
        else if let bestActive { result.latestAlert = active.values[bestActive].flow }
        if history {
            let recent = (active.values.map(\.flow) + incidents.map(\.flow) + closed.map(\.flow)).sorted {
                ($0.lastSeen, $0.id) > ($1.lastSeen, $1.id)
            }
            let priority = recent.filter(\.alert).prefix(128)
            let rest = recent.filter { !$0.alert }.prefix(128)
            result.history = (Array(priority) + Array(rest)).sorted { ($0.lastSeen, $0.id) > ($1.lastSeen, $1.id) }
        }
        return result
    }
}
