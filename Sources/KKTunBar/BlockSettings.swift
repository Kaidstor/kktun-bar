import Foundation

struct BlockChange: Sendable {
    let group: String
    let mode: BlockMode
    var children: ChildBlock = .inherit
    var exceptions: [String] = []
    var allowedIPs: [String] = []
    var allowLocal = false

    func updating(_ rules: [BlockRule], groups: [WatchGroup]) throws -> [BlockRule] {
        let name = group.lowercased()
        let existing = rules.first { $0.group.lowercased() == name }
        let watch = groups.first { $0.name.lowercased() == name }
        guard !group.isEmpty, watch != nil || existing != nil else { throw BarError("Группа не найдена") }
        var result = rules.filter { $0.group.lowercased() != name }
        if mode == .off {
            guard children == .inherit, exceptions.isEmpty, allowedIPs.isEmpty, !allowLocal else { throw BarError("Для отключения не нужны исключения") }
            return result
        }
        guard let watch, watch.enabled else { throw BarError("Сначала включите слежение за группой") }
        guard result.count < 16, exceptions.count <= 32, Set(exceptions).count == exceptions.count,
              children != .off || exceptions.isEmpty, Set(exceptions).isDisjoint(with: watch.processes),
              exceptions.allSatisfy({ name in
                  !name.isEmpty && name.utf8.count <= 128 && !name.hasPrefix("-") && !name.contains("/") &&
                  !name.contains(",") && !name.allSatisfy(\.isNumber) &&
                  name == name.trimmingCharacters(in: .whitespacesAndNewlines) &&
                  name.rangeOfCharacter(from: .controlCharacters) == nil
              }) else { throw BarError("Проверьте исключения. Нужны уникальные имена дочерних процессов, до 32 имён.") }
        guard allowedIPs.count <= 32, Set(allowedIPs.compactMap(IPNetwork.init)).count == allowedIPs.count else {
            throw BarError("Укажите до 32 разных IP или подсетей без имён и портов. Пример — 192.168.1.0/24. Нулевая маска запрещена.")
        }
        result.append(BlockRule(group: watch.name, processes: watch.processes, mode: mode,
                                children: children, exceptions: exceptions, allowedIPs: allowedIPs, allowLocal: allowLocal))
        return result.sorted { $0.group < $1.group }
    }
}

enum BlockCommand: Sendable {
    case status, history, disable, set(BlockChange)

    static func parse(_ args: [String]) throws -> Self {
        switch args {
        case ["status"]: return .status
        case ["history"]: return .history
        case ["disable"]: return .disable
        default: break
        }
        guard args.count >= 3, args[0] == "set", args.count % 2 == 1, let mode = BlockMode(rawValue: args[2]),
              !args[1].isEmpty && !args[1].hasPrefix("-") else {
            throw BarError("Используйте protection set ИМЯ off|no-direct|bridge-only")
        }
        var children: ChildBlock?
        var exceptions = [String]()
        var addresses = [String]()
        var local: Bool?
        for index in stride(from: 3, to: args.count, by: 2) {
            let value = args[index+1]
            switch args[index] {
            case "--children" where children == nil && mode != .off:
                guard let choice = ChildBlock(rawValue: value) else { throw BarError("Нужно inherit, no-direct или off") }
                children = choice
            case "--except" where mode != .off: exceptions.append(value)
            case "--allow-ip" where mode != .off: addresses.append(value)
            case "--allow-local" where local == nil && mode != .off && ["on", "off"].contains(value): local = value == "on"
            default: throw BarError("Лишний параметр блокировки")
            }
        }
        return .set(BlockChange(group: args[1], mode: mode, children: children ?? .inherit, exceptions: exceptions,
                                allowedIPs: addresses, allowLocal: local ?? false))
    }
}

struct BlockStatus: Codable, Equatable, Sendable {
    enum State: String, Codable, Equatable { case off, pending, active, unconfirmed, unavailable }
    var state: State
    var rules: [BlockRule] = []
    var detail: String?
    var events: [BlockEvent]?
    var unidentified: Int?
#if APP_STORE
    var flows = [FlowEntry]()
#endif

    static func verify(_ policy: BlockPolicy, receipt: FilterReceipt?) -> Self {
        guard let receipt, receipt.policy == policy else {
            return Self(state: .unconfirmed, rules: policy.rules,
                        detail: "macOS сохранила правила. Фильтр ещё не подтвердил их применение.")
        }
#if APP_STORE
        return Self(state: .active, rules: policy.rules, events: receipt.events,
                    unidentified: receipt.unidentified, flows: receipt.flows)
#else
        return Self(state: .active, rules: policy.rules, events: receipt.events,
                    unidentified: receipt.unidentified)
#endif
    }

    var message: String {
        if let detail { return detail }
        switch state {
        case .off: return "Блокировка выключена"
        case .active: return "Фильтр работает · групп \(rules.count)"
        case .unavailable: return "Фильтр недоступен"
        case .pending: return "Ожидаем разрешения macOS"
        case .unconfirmed: return "Работа фильтра не подтверждена"
        }
    }

    func report(history: Bool = false) -> Self {
        var result = self
        if !history { result.events = nil }
        return result
    }
}
