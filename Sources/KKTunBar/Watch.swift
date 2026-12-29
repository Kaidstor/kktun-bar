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
    var ignoreChildProcesses: [String]?

    var ruleSummary: String {
        var rules = [String]()
        if let mode = auditChildren, mode != .all {
            rules.append("Дочерние · " + mode.title.lowercased())
        }
        if expected == .any && auditMixed == .allow { rules.append("Можно совмещать мост и VPN") }
        if expected == .any && auditDirect == .allow { rules.append("Разрешён прямой выход") }
        if let list = ignoreChildProcesses, !list.isEmpty {
            rules.append("Исключения · " + list.joined(separator: ", "))
        }
        return rules.joined(separator: " · ")
    }

    static let gemini = Self(name: "Gemini", processes: ["agy", "Antigravity"])
    static let codex = Self(name: "Codex", processes: ["codex", "ChatGPT"])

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
              let port = SocketDestination(row)?.port, ports.contains(port) else { return false }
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
        func valid(_ value: String) -> Bool {
            !value.isEmpty && value.utf8.count <= 128 && !value.hasPrefix("-") &&
            value.trimmingCharacters(in: .whitespacesAndNewlines) == value &&
            value.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil
        }
        func validProcess(_ value: String) -> Bool {
            valid(value) && !value.contains("/") && !value.contains(",") && !value.allSatisfy(\.isNumber)
        }
        for group in groups {
            guard valid(group.name), names.insert(group.name.lowercased()).inserted else {
                throw BarError("Укажите уникальное непустое имя группы до 128 байт")
            }
            guard (1...18).contains(group.processes.count), Set(group.processes).count == group.processes.count,
                  group.processes.allSatisfy(validProcess) else {
                throw BarError("Нужно от 1 до 18 имён процессов без повторов, путей, запятых или PID")
            }
            if let ignored = group.ignoreChildProcesses {
                guard ignored.count <= 32, Set(ignored).count == ignored.count, ignored.allSatisfy(validProcess),
                      Set(ignored).isDisjoint(with: group.processes) else {
                    throw BarError("Укажите до 32 разных имён дочерних процессов без путей, PID и основных процессов группы")
                }
            }
            guard (1...32).contains(group.ports.count), Set(group.ports).count == group.ports.count,
                  group.ports.allSatisfy({ (1...65535).contains($0) }) else {
                throw BarError("Укажите от 1 до 32 разных портов в диапазоне 1…65535")
            }
        }
        // nettop exits with EX_USAGE above 20 filters. Keep two for the bridge PIDs.
        guard Set(groups.filter(\.enabled).flatMap(\.processes)).count <= 18 else {
            throw BarError("nettop допускает до 18 разных имён процессов в активных группах с учётом моста")
        }
        return self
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
            if let list = change.ignoreChildProcesses { next.groups[i].ignoreChildProcesses = list.isEmpty ? nil : list }
        }
        return try next.validated()
    }
}
