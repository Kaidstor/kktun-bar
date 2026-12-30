import Foundation

struct BarError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

enum Expectation: String, Codable, CaseIterable {
    case any, bridge, http, socks, kkproxy, direct

    var title: String {
        switch self {
        case .any: "любой"
        case .bridge: "мост KKTun"
        case .http: "HTTP 10820"
        case .socks: "SOCKS 10819"
        case .kkproxy: "KkProxy"
        case .direct: "прямое соединение"
        }
    }
}

enum ChildAlerts: String, Codable, CaseIterable {
    case all, directOnly = "direct-only", none

    var title: String {
        switch self {
        case .all: "По правилам группы"
        case .directOnly: "Только прямой выход"
        case .none: "Без предупреждений"
        }
    }
}

enum AuditAction: String, Codable { case warn, allow }

struct WatchGroup: Codable, Equatable, Sendable {
    var name: String
    var processes: [String]
    var ports = [443, 10819, 10820]
    var expected = Expectation.any
    var enabled = true
    var auditChildren: ChildAlerts?
    var auditMixed: AuditAction?
    var auditDirect: AuditAction?
    var auditChromeHelper: AuditAction?
    var ignoreRules: [AuditRule]?
    var ignoreChildProcesses: [String]?
    var ignoreIPs: [String]?
    var ignoreDomains: [String]?

    fileprivate static func validName(_ value: String) -> Bool {
        (1...128).contains(value.utf8.count) && !value.hasPrefix("-") &&
        value.trimmingCharacters(in: .whitespacesAndNewlines) == value &&
        value.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil
    }

    static func validProcess(_ value: String) -> Bool {
        validName(value) && !value.contains("/") && !value.contains(",") && !value.allSatisfy(\.isNumber)
    }

    var rules: [AuditRule] {
        if let ignoreRules { return ignoreRules }
        return processes.contains("codex") && auditChromeHelper != .warn ? [.chromeHelper] : []
    }

    var auditDomains: [String] {
        let names = ignoreDomains ?? []
        guard let ignoreRules, ignoreRules.contains(where: { $0.domain != nil }) else { return names }
        return names + ignoreRules.compactMap(\.domain)
    }

    var ruleSummary: String {
        var rules = [String]()
        if let mode = auditChildren, mode != .all {
            rules.append("Дочерние · " + mode.title.lowercased())
        }
        if expected == .any && auditMixed == .allow { rules.append("Можно совмещать мост и VPN") }
        if expected == .any && auditDirect == .allow { rules.append("Разрешён прямой выход") }
        if !self.rules.isEmpty { rules.append("Составные исключения · \(self.rules.count)") }
        if let list = ignoreChildProcesses, !list.isEmpty {
            rules.append("Исключения · " + list.joined(separator: ", "))
        }
        let count = (ignoreIPs?.count ?? 0) + (ignoreDomains?.count ?? 0)
        if count > 0 { rules.append("Исключено адресов · \(count)") }
        return rules.joined(separator: " · ")
    }

    static let gemini = Self(name: "Gemini", processes: ["agy", "Antigravity"])
    static let codex = Self(name: "Codex", processes: ["codex", "ChatGPT"], ignoreRules: [.chromeHelper])

    var label: String {
        if name == Self.gemini.name && processes == Self.gemini.processes { return "Gemini · Antigravity" }
        if name == Self.codex.name && processes == Self.codex.processes { return "GPT · Codex" }
        return name
    }

    func sameFilter(as other: Self) -> Bool {
        Set(processes) == Set(other.processes) && Set(ports) == Set(other.ports)
    }

    func matches(_ row: Connection, owner: String? = nil) -> Bool {
        guard row.established, processes.contains(owner ?? row.process),
              let port = SocketDestination.port(of: row), ports.contains(port) else { return false }
        return (port != 10819 && port != 10820) || row.viaBridge
    }
}

struct WatchConfig: Codable, Equatable, Sendable {
    var version = 1
    var groups: [WatchGroup] = [.gemini, .codex]
    var audit: Bool?
    var auditEnabled: Bool { audit == true }

    func validated() throws -> Self {
        guard version == 1, groups.count <= 16 else { throw BarError("Нужна версия 1 и не более 16 групп") }
        var names = Set<String>()
        var normalized = self
        var domains = Set<String>()
        for (index, group) in groups.enumerated() {
            guard WatchGroup.validName(group.name), names.insert(group.name.lowercased()).inserted else {
                throw BarError("Укажите уникальное непустое имя группы до 128 байт")
            }
            guard (1...18).contains(group.processes.count), Set(group.processes).count == group.processes.count,
                  group.processes.allSatisfy(WatchGroup.validProcess) else {
                throw BarError("Нужно от 1 до 18 имён процессов без повторов, путей, запятых или PID")
            }
            if group.ignoreRules != nil || group.processes.contains("codex") || group.auditChromeHelper != nil {
                let rules = try group.rules.map { try $0.validated() }
                guard rules.count <= 32, Set(rules).count == rules.count else {
                    throw BarError("В группе можно задать до 32 разных составных исключений.")
                }
                normalized.groups[index].ignoreRules = rules
                normalized.groups[index].auditChromeHelper = nil
                domains.formUnion(rules.compactMap(\.domain))
            }
            if let ignored = group.ignoreChildProcesses {
                guard ignored.count <= 32, Set(ignored).count == ignored.count, ignored.allSatisfy(WatchGroup.validProcess),
                      Set(ignored).isDisjoint(with: group.processes) else {
                    throw BarError("Укажите до 32 разных имён дочерних процессов без путей, PID и основных процессов группы")
                }
            }
            if let ips = group.ignoreIPs {
                let values = ips.compactMap(AuditDestination.ip)
                guard ips.count <= 64, Set(values).count == ips.count else {
                    throw BarError("Укажите до 64 разных IPv4 или IPv6 без портов и подсетей")
                }
                normalized.groups[index].ignoreIPs = values
            }
            if let raw = group.ignoreDomains {
                let values = raw.compactMap(AuditDestination.domain)
                domains.formUnion(values)
                guard Set(values).count == raw.count else {
                    throw BarError("Укажите разные домены без *, портов и путей. Всего до 64 доменов.")
                }
                normalized.groups[index].ignoreDomains = values
            }
            guard domains.count <= 64 else { throw BarError("Всего в исключениях может быть до 64 разных доменов.") }
            guard (1...32).contains(group.ports.count), Set(group.ports).count == group.ports.count,
                  group.ports.allSatisfy({ (1...65535).contains($0) }) else {
                throw BarError("Укажите от 1 до 32 разных портов в диапазоне 1…65535")
            }
        }
        // nettop exits with EX_USAGE above 20 filters. Keep two for the bridge PIDs.
        guard Set(groups.filter(\.enabled).flatMap(\.processes)).count <= 18 else {
            throw BarError("nettop допускает до 18 разных имён процессов в активных группах с учётом моста")
        }
        return normalized
    }

    func changing(_ change: WatchChange) throws -> Self {
        var next = self
        let existing = groups.firstIndex { $0.name.lowercased() == change.name.lowercased() }
        let i: Int
        if change.action == .add {
            guard existing == nil else { throw BarError("Группа уже существует. Используйте watch edit") }
            i = groups.count
            next.groups.append(WatchGroup(name: change.name, processes: []))
        } else {
            guard let existing else { throw BarError("Группа не найдена. Смотрите watch list") }
            i = existing
        }
        switch change.action {
        case .remove: next.groups.remove(at: i)
        case .enable, .disable: next.groups[i].enabled = change.action == .enable
        case .edit, .add:
            if let name = change.rename { next.groups[i].name = name }
            if !change.processes.isEmpty { next.groups[i].processes = change.processes }
            if !change.ports.isEmpty { next.groups[i].ports = change.ports }
            if let expected = change.expected { next.groups[i].expected = expected }
            if let mode = change.auditChildren { next.groups[i].auditChildren = mode == .all ? nil : mode }
            if let mixed = change.auditMixed { next.groups[i].auditMixed = mixed == .warn ? nil : mixed }
            if let direct = change.auditDirect { next.groups[i].auditDirect = direct == .warn ? nil : direct }
            if let replacement = change.ignoreRules { next.groups[i].ignoreRules = replacement }
            if !change.removeRules.isEmpty || !change.addRules.isEmpty || change.auditChromeHelper != nil {
                var rules = next.groups[i].rules
                for rule in change.removeRules {
                    guard let index = rules.firstIndex(of: rule) else {
                        throw BarError("Исключение не найдено. Проверьте watch list.")
                    }
                    rules.remove(at: index)
                }
                rules += change.addRules
                if let chrome = change.auditChromeHelper {
                    guard next.groups[i].processes.contains("codex") else {
                        throw BarError("Для правила Chrome Helper в группе нужен процесс codex")
                    }
                    if chrome == .warn { rules.removeAll { $0 == .chromeHelper } }
                    else if !rules.contains(.chromeHelper) { rules.append(.chromeHelper) }
                }
                next.groups[i].ignoreRules = rules
            }
            if let list = change.ignoreChildProcesses { next.groups[i].ignoreChildProcesses = list.isEmpty ? nil : list }
            if let list = change.ignoreIPs { next.groups[i].ignoreIPs = list.isEmpty ? nil : list }
            if let list = change.ignoreDomains { next.groups[i].ignoreDomains = list.isEmpty ? nil : list }
        }
        return try next.validated()
    }
}
