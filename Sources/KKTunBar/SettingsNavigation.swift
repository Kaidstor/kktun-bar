import Foundation

struct SettingsNavigation {
    private(set) var selected = ""
    private(set) var back = [String]()
    private(set) var forward = [String]()

    mutating func select(_ name: String) {
        guard name != selected else { return }
        back.append(selected)
        if back.count > 64 { back.removeFirst() }
        selected = name
        forward.removeAll()
    }

    mutating func moveBack() {
        guard let last = back.popLast() else { return }
        forward.append(selected)
        selected = last
    }

    mutating func moveForward() {
        guard let next = forward.popLast() else { return }
        back.append(selected)
        selected = next
    }

    mutating func reconcile(_ names: [String]) {
        let pages = Set(names).union([""])
        func surviving(_ history: [String]) -> [String] {
            history.reduce(into: []) { kept, page in
                if pages.contains(page), kept.last != page { kept.append(page) }
            }
        }
        back = surviving(back)
        forward = surviving(forward)
        if !pages.contains(selected) { selected = back.popLast() ?? "" }
        if back.last == selected { back.removeLast() }
        if forward.last == selected { forward.removeLast() }
    }

    static func matches(_ group: WatchGroup?, query: String) -> Bool {
        guard !query.isEmpty else { return true }
        let fields: [String]
        if let group {
            fields = [group.label, group.name, group.expected.title,
                      "группа слежение процессы порты ожидаемый маршрут предупреждения об обходах блокировка дочерние команды исключения"]
                + group.processes + group.ports.map(String.init)
        } else {
            fields = ["Общие KKTun Bar запускать при входе автозапуск скорость моста в строке меню панель",
                      "показывать группы без сеансов контроль трафика контроль обхода прокси сетевой фильтр сетевые расширения macOS"]
        }
        let haystack = fields.joined(separator: " ")
        return query.split(whereSeparator: \.isWhitespace).allSatisfy {
            haystack.localizedCaseInsensitiveContains($0)
        }
    }
}
