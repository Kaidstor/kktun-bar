import Foundation

struct WatchChange: Sendable {
    enum Action: String { case add, edit, remove, enable, disable }
    let action: Action
    let name: String
    var processes = [String]()
    var ports = [Int]()
    var expected: Expectation?
    var rename: String?
    var auditChildren: ChildAlerts?
    var auditMixed: AuditAction?
    var auditDirect: AuditAction?
    var auditChromeHelper: AuditAction?
    var ignoreRules: [AuditRule]?
    var addRules = [AuditRule]()
    var removeRules = [AuditRule]()
    var ignoreChildProcesses: [String]?
    var ignoreIPs: [String]?
    var ignoreDomains: [String]?
}

enum AuditCommand: String, Sendable {
    case enable, disable, status, history, show, clear
}

enum BarCommand: Sendable {
    case status, refresh, stats, history, list, change(WatchChange)
    case audit(AuditCommand)
    case protection(BlockCommand)

    static let help = """
    KKTun Bar · локальный монитор запущенного приложения
    kktun-bar status [--json]          Последний замер
    kktun-bar refresh [--json]         Дождаться полного замера
    kktun-bar stats | history          Счётчики или до 36 замеров в JSON
    kktun-bar watch list               Настройки всех групп
    kktun-bar watch add ИМЯ --process ИМЯ [--port N] [--expect МАРШРУТ]
    kktun-bar watch edit ИМЯ [--name ИМЯ] [--process ИМЯ] [--port N] [--expect МАРШРУТ]
    kktun-bar watch enable|disable|remove ИМЯ
    Параметры watch add и watch edit для контроля обхода
      --audit-children all|direct-only|none   Все отклонения, только прямые или без тревог
      --audit-direct warn|allow               Прямой выход при ожидании any
      --audit-mixed warn|allow                Мост и VPN при ожидании any
      --add-rule УСЛОВИЯ                      Добавить исключение, все условия должны совпасть
      --remove-rule УСЛОВИЯ                   Удалить ровно одно такое правило из watch list
    Например, watch edit Gemini --add-rule 'process=curl,port=443,domain=api.example.org'
    Условия через запятую: root, process, route (direct|bridge|kkproxy|otherTunnel),
    port, ip или domain, reason (direct|mixed|unexpectedRoute). Имя процесса точное.
    Для замены передайте --remove-rule и --add-rule в одной команде.
    По умолчанию у codex есть правило для Chrome Helper через KkProxy на 443.
      --audit-chrome-helper warn|allow        Снять или вернуть исходное правило (совместимость с 1.7.4)
      --ignore-child ИМЯ                      Исключить команду и её потомков из предупреждений
      --ignore-ip IP                          Исключить один IPv4 или IPv6 на всех портах
      --ignore-domain ДОМЕН                   Точное имя, для соединений без имени сверять IP по DNS
    На общем IP исключение по DNS может скрыть предупреждения о других сайтах.
    По умолчанию дочерние процессы all, прямой и смешанный выход warn.
    Списки --ignore-child, --ignore-ip, --ignore-domain пусты. Повторяйте параметр для замены списка.
    Значение - очищает соответствующий список. История и блокировка не меняются.
    kktun-bar audit enable|disable     Контроль всех портов и дочерних процессов
    kktun-bar audit status|show        Сводка или открытие панели маршрутов
    kktun-bar audit history [--json]   Недавние соединения и предупреждения
      --resolve                        Запросить PTR для прямых выходов и обходов через VPN (до 8 IP)
    kktun-bar audit clear              Начать отсчёт заново
    kktun-bar protection status|history  Состояние фильтра и отклонённые соединения
    kktun-bar protection set ИМЯ off|no-direct|bridge-only
      [--children inherit|no-direct|off] [--except ИМЯ ...]
      [--allow-local on|off] [--allow-ip IP_ИЛИ_ПОДСЕТЬ ...]
    Исключения по IP пусты, --allow-local off по умолчанию. on разрешает локальную сеть и адреса этого Mac.
    kktun-bar protection disable       Выключить блокировку всех групп
    Блокировка выключена по умолчанию. При включении дочерние процессы наследуют
    режим (inherit), список исключений пуст. Команда set заменяет правило целиком.
    no-direct отклоняет и неподтверждённый VPN. bridge-only разрешает только мост KKTun.

    --json доступен для всех команд. Повторяйте --process и --port для списков.
    При edit заданный список заменяется целиком. По умолчанию порты 443, 10819 и 10820.
    --expect any (по умолчанию), bridge, http, socks, kkproxy или direct.
    Ожидание влияет только на предупреждения. Сетевые настройки не меняются.
    Имя claude учитывает и версии Claude Code в ~/.local/share/claude/versions.
    Например, kktun-bar watch add Claude --process claude --audit-children direct-only
    """

    static func parse(_ args: [String]) throws -> Self {
        if args.first == "protection" { return .protection(try BlockCommand.parse(Array(args.dropFirst()))) }
        if args.count == 2, args[0] == "audit", let action = AuditCommand(rawValue: args[1]) {
            return .audit(action)
        }
        switch args {
        case ["status"]: return .status
        case ["refresh"]: return .refresh
        case ["stats"]: return .stats
        case ["history"]: return .history
        case ["watch", "list"]: return .list
        default: break
        }
        guard args.count >= 3, args[0] == "watch", let action = WatchChange.Action(rawValue: args[1]),
              !args[2].isEmpty, !args[2].hasPrefix("-") else {
            throw BarError("Неверная команда. Смотрите kktun-bar --help")
        }
        var change = WatchChange(action: action, name: args[2])
        if action != .add && action != .edit {
            guard args.count == 3 else { throw BarError("Для этой команды требуется только имя группы") }
            return .change(change)
        }
        guard args.count > 3, args.count % 2 == 1 else { throw BarError("Нужны параметры и их значения") }
        func append(_ value: String, to list: inout [String]?, option: String) throws {
            guard list == nil || (value != "-" && list?.isEmpty == false) else {
                throw BarError("Для очистки укажите \(option) - без других значений этого параметра")
            }
            list = (list ?? []) + (value == "-" ? [] : [value])
        }
        for i in stride(from: 3, to: args.count, by: 2) {
            let value = args[i + 1]
            switch args[i] {
            case "--name" where action == .edit && change.rename == nil: change.rename = value
            case "--process": change.processes.append(value)
            case "--audit-children" where change.auditChildren == nil:
                guard let mode = ChildAlerts(rawValue: value) else { throw BarError("Нужно all, direct-only или none") }
                change.auditChildren = mode
            case "--audit-direct" where change.auditDirect == nil:
                guard let action = AuditAction(rawValue: value) else { throw BarError("Нужно warn или allow") }
                change.auditDirect = action
            case "--audit-mixed" where change.auditMixed == nil:
                guard let action = AuditAction(rawValue: value) else { throw BarError("Нужно warn или allow") }
                change.auditMixed = action
            case "--audit-chrome-helper" where change.auditChromeHelper == nil:
                guard let action = AuditAction(rawValue: value) else { throw BarError("Нужно warn или allow") }
                change.auditChromeHelper = action
            case "--add-rule": change.addRules.append(try AuditRule.parse(value))
            case "--remove-rule" where action == .edit: change.removeRules.append(try AuditRule.parse(value))
            case "--ignore-child": try append(value, to: &change.ignoreChildProcesses, option: args[i])
            case "--ignore-ip": try append(value, to: &change.ignoreIPs, option: args[i])
            case "--ignore-domain": try append(value, to: &change.ignoreDomains, option: args[i])
            case "--port":
                guard let port = Int(value) else { throw BarError("Для --port нужно целое число") }
                change.ports.append(port)
            case "--expect" where change.expected == nil:
                guard let expected = Expectation(rawValue: value) else {
                    throw BarError("Маршруты: " + Expectation.allCases.map(\.rawValue).joined(separator: ", "))
                }
                change.expected = expected
            default: throw BarError("Неизвестный или повторный параметр. Смотрите kktun-bar --help")
            }
        }
        if action == .add && change.processes.isEmpty { throw BarError("Укажите хотя бы один --process") }
        if change.auditChromeHelper != nil && (!change.addRules.isEmpty || !change.removeRules.isEmpty) {
            throw BarError("Не смешивайте --audit-chrome-helper с составными правилами в одной команде.")
        }
        return .change(change)
    }
}

struct ControlRequest: Codable {
    var version = 1
    let args: [String]

    func command() throws -> BarCommand {
        guard version == 1 else { throw BarError("Поддерживается API версии 1") }
        return try BarCommand.parse(args)
    }
}

struct TrafficReport: Codable {
    let source: String
    let bytes: Bytes
    let bytesPerSecond: Bytes
    let lastActivity: Date?
    let history: [Meter.Point]?

    init(_ meter: Meter, source: String, history: Bool) {
        self.source = source
        bytes = meter.total
        bytesPerSecond = meter.rate
        lastActivity = meter.lastActivity
        self.history = history ? meter.points : nil
    }
}

struct AppReport: Codable {
    let name: String
    let expected: Expectation
    let state: Observation
    let connections: Int?
    let routes: [String]
    let vpnInterface: String?
    let profile: String?
    let description: String
    let warning: String?
    let traffic: TrafficReport?

    init(_ provider: Provider, snapshot: Snapshot, history: Bool) {
        name = provider.group.name
        expected = provider.group.expected
        state = provider.observation(snapshot)
        let measured = state != .disabled && state != .noData
        connections = measured ? provider.count : nil
        routes = measured ? provider.routes.map(\.code).sorted() : []
        let viaVPN = measured && provider.routes.contains(.vpn)
        vpnInterface = viaVPN ? snapshot.vpn.device : nil
        profile = viaVPN && !snapshot.vpn.profile.isEmpty ? snapshot.vpn.profile : nil
        description = provider.describe(snapshot)
        warning = provider.warning(snapshot)
        traffic = measured ? TrafficReport(provider.meter, source: snapshot.source.rawValue, history: history) : nil
    }
}

struct ControlReply: Codable {
    var version = 1
    var pid: Int32? = getpid()
    var ok = true
    var error: String?
    var configError: String?
    var networkSource: String?
    var groups: [WatchGroup]?
    var sampledAt: Date?
    var countersAt: Date?
    var ready: Bool?
    var issue: String?
    var http: Bool?
    var socks: Bool?
    var clients: Int?
    var accepted: Int?
    var bridge: TrafficReport?
    var wire: TrafficReport?
    var apps: [AppReport]?
    var audit: AuditReport?
    var protection: BlockStatus?

    static func failure(_ error: Error) -> Self {
        Self(ok: false, error: (error as? BarError)?.description ?? "Ошибка локального API KKTun Bar")
    }

    static func report(_ s: Snapshot, issue: String?, history: Bool) -> Self {
        var result = Self(sampledAt: s.date, countersAt: s.counterDate, ready: s.ready, issue: issue)
        result.networkSource = s.date == nil ? nil : s.source.rawValue
        result.apps = s.providers.map { AppReport($0, snapshot: s, history: history) }
        result.audit = s.auditStatus
        guard s.date != nil, s.problem == nil else { return result }
        result.http = s.http
        result.socks = s.socks
        result.clients = s.clients
        result.accepted = s.counters?.socks.accepted
        result.bridge = TrafficReport(s.bridge, source: s.counters == nil ? s.source.rawValue : "kktun", history: history)
        result.wire = TrafficReport(s.wire, source: s.counters?.quic == nil ? s.source.rawValue : "quic", history: history)
        return result
    }

    var summary: String {
        var lines = [String]()
        if let configError { lines.append("⚠ \(configError)") }
        if let groups {
            if groups.isEmpty { lines.append("Нет групп") }
            for group in groups {
                let ports = group.ports.map(String.init).joined(separator: ",")
                let names = group.processes.joined(separator: ", ")
                lines.append("\(group.name) · \(group.enabled ? "вкл" : "выкл") · \(names) · \(ports) · \(group.expected.rawValue)")
                if !group.ruleSummary.isEmpty { lines.append("  \(group.ruleSummary)") }
                for (index, rule) in group.rules.enumerated() {
                    lines.append("  \(index + 1). \(rule.expression)")
                }
            }
        }
        if let ready {
            lines.append("Мост · " + (issue ?? (ready ? "запущен" : "нет данных")))
            if let sampledAt { lines.append("Замер приложений · \(sampledAt.formatted())") }
        }
        for app in apps ?? [] {
            lines.append("\(app.name) · \(app.description)" + (app.warning.map { " ⚠ \($0)" } ?? ""))
        }
        if let audit, audit.enabled || apps == nil {
            lines.append("Контроль обхода · \(audit.message)")
            if let alert = audit.latestAlert, let reason = alert.explanation {
                lines.append("⚠ \(alert.group) · \(alert.routeTitle) · \(alert.target) · \(reason)")
            }
            if apps == nil {
                for t in audit.totals {
                    lines.append("\(t.group) · \(t.title) · \(t.active) открыто · ↓ \(Bytes.format(t.bytes.down)) ↑ \(Bytes.format(t.bytes.up))")
                }
                for flow in audit.history ?? [] {
                    let time = flow.lastSeen.formatted(date: .omitted, time: .standard)
                    let peer = flow.nameSource == "ptr" ? "\(flow.address):\(flow.port) · PTR \(flow.hostname ?? "")" : flow.target
                    let reason = flow.explanation.map { " · \($0)" } ?? ""
                    let thread = flow.thread.map { " · T3 · " + $0.title } ?? ""
                    lines.append("\(flow.alert ? "⚠ " : "")\(time) · \(flow.group) · \(flow.origin)\(thread) · \(flow.routeTitle) · \(flow.device) · \(peer) · ↓ \(Bytes.format(flow.bytes.down)) ↑ \(Bytes.format(flow.bytes.up))\(reason)")
                }
            }
        }
        if let protection, apps == nil || protection.state != .off {
            lines.append(protection.message)
            for rule in protection.rules {
                lines.append("\(rule.group) · \(rule.mode.title) · дочерние — \(rule.children.title)")
                if rule.allowLocal == true { lines.append("Разрешена локальная сеть и этот Mac") }
                if let ips = rule.allowedIPs { lines.append("Разрешены адреса · " + ips.joined(separator: ", ")) }
                if !rule.exceptions.isEmpty { lines.append("Исключения · " + rule.exceptions.joined(separator: ", ")) }
            }
            if let count = protection.unidentified, count > 0 {
                lines.append("Не удалось определить процесс · " + String(count))
            }
            for event in protection.events ?? [] {
                let reason = event.reason.map { " · " + $0.title } ?? ""
                lines.append("\(event.time.formatted()) · \(event.group) · \(event.process) · заблокировано · \(event.summary)\(reason)")
            }
        }
        return lines.joined(separator: "\n")
    }
}

enum BarCLI {
    static func run(_ arguments: [String]) -> Never {
        if arguments.isEmpty || arguments.contains("--help") || arguments == ["-h"] {
            print(BarCommand.help)
            exit(0)
        }
        let resolving = arguments.contains("--resolve")
        let args = arguments.filter { $0 != "--json" && $0 != "--resolve" }
        let json = arguments.contains("--json") || args == ["stats"] || args == ["history"]
        var code: Int32 = 2
        do {
            if resolving && args != ["audit", "history"] { throw BarError("--resolve доступен для audit history") }
            _ = try BarCommand.parse(args)
            code = 1
            var data = try ControlSocket.call(ControlRequest(args: args))
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .millisecondsSince1970
            var reply = try decoder.decode(ControlReply.self, from: data)
            guard reply.version == 1 else { throw BarError("Несовместимая версия API") }
            if resolving, var history = reply.audit?.history {
                let addresses = history.filter(\.canResolve).map(\.address)
                let names = ReverseDNS.names(addresses)
                for i in history.indices where history[i].canResolve {
                    if let name = names[history[i].address] {
                        history[i].hostname = name
                        history[i].nameSource = "ptr"
                    }
                }
                reply.audit?.history = history
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .millisecondsSince1970
                data = try encoder.encode(reply)
            }
            if json { print(String(decoding: data, as: UTF8.self)) }
            else if reply.ok { print(reply.summary) }
            else { throw BarError(reply.error ?? "Ошибка команды") }
            exit(reply.ok ? 0 : 1)
        } catch {
            var reply = ControlReply.failure(error)
            reply.pid = nil
            if json, let data = try? JSONEncoder().encode(reply) {
                print(String(decoding: data, as: UTF8.self))
            } else {
                FileHandle.standardError.write(Data(((reply.error ?? "Ошибка") + "\n").utf8))
            }
            exit(code)
        }
    }
}
