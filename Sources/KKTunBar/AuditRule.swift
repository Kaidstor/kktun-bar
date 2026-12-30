import Foundation

struct AuditRule: Codable, Hashable, Sendable {
    var root: String?
    var process: String?
    var route: AuditRoute?
    var port: Int?
    var ip: String?
    var domain: String?
    var reason: AuditFlow.Reason?

    static let chromeHelper = Self(root: "codex", process: "Google Chrome Helper (Aperitif)",
                                   route: .kkproxy, port: 443, reason: .mixed)
    static let routes: [AuditRoute] = [.direct, .bridge, .kkproxy, .otherTunnel]

    func validated() throws -> Self {
        guard self != Self() else { throw BarError("Задайте хотя бы одно условие исключения.") }
        for value in [root, process].compactMap({ $0 }) where !WatchGroup.validProcess(value) {
            throw BarError("Нужно точное имя процесса без пути, запятых или PID.")
        }
        if let port, !(1...65535).contains(port) { throw BarError("Нужен порт от 1 до 65535.") }
        if let route {
            guard Self.routes.contains(route) else { throw BarError("Для этого маршрута нет предупреждений.") }
            if let reason, (route == .direct) != (reason == .direct) || (route == .bridge && reason == .mixed) {
                throw BarError("Такое предупреждение невозможно для выбранного маршрута.")
            }
        }
        guard ip == nil || domain == nil else { throw BarError("Выберите либо IP, либо домен.") }
        var result = self
        if let ip {
            guard let value = AuditDestination.ip(ip) else { throw BarError("Нужен IPv4 или IPv6 без порта.") }
            result.ip = value
        }
        if let domain {
            guard let value = AuditDestination.domain(domain) else { throw BarError("Нужен домен без протокола и пути.") }
            result.domain = value
        }
        return result
    }

    func matches(_ flow: AuditFlow, canonicalIP: String?, hostname: String?, dnsMatches: [String: Bool]) -> Bool {
        if let root, root != flow.root { return false }
        if let process, process != flow.process { return false }
        if let route, route != flow.route { return false }
        if let port, port != flow.port { return false }
        if let reason, reason != flow.reason { return false }
        if let ip, ip != canonicalIP { return false }
        if let domain {
            return flow.hostname == nil ? dnsMatches[domain] == true : domain == hostname
        }
        return true
    }

    static func parse(_ text: String) throws -> Self {
        var rule = Self()
        var keys = Set<String>()
        for item in text.split(separator: ",", omittingEmptySubsequences: false) {
            let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2, !pair[1].isEmpty, keys.insert(String(pair[0])).inserted else {
                throw BarError("Перечислите условия без повторов, например process=curl,port=443.")
            }
            let value = String(pair[1])
            switch pair[0] {
            case "root": rule.root = value
            case "process": rule.process = value
            case "route":
                guard let route = AuditRoute(rawValue: value) else { throw BarError("Неизвестный маршрут исключения.") }
                rule.route = route
            case "port":
                guard let port = Int(value) else { throw BarError("Укажите номер порта.") }
                rule.port = port
            case "ip": rule.ip = value
            case "domain": rule.domain = value
            case "reason":
                guard let reason = AuditFlow.Reason(rawValue: value) else { throw BarError("Неизвестная причина предупреждения.") }
                rule.reason = reason
            default: throw BarError("Неизвестное условие. Смотрите kktun-bar --help.")
            }
        }
        return try rule.validated()
    }

    var expression: String {
        let fields: [(String, String?)] = [
            ("root", root), ("process", process), ("route", route?.rawValue), ("port", port.map(String.init)),
            ("ip", ip), ("domain", domain), ("reason", reason?.rawValue)
        ]
        return fields.compactMap { key, value in value.map { key + "=" + $0 } }.joined(separator: ",")
    }
}
