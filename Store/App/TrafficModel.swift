import SwiftUI
import Darwin

struct BarError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

struct WatchGroup: Codable, Equatable, Identifiable {
    var name: String
    var processes: [String]
    var enabled = true
    var id: String { name }

    static let initial = [
        Self(name: "Gemini", processes: ["agy", "Antigravity"]),
        Self(name: "Codex", processes: ["codex", "ChatGPT"]),
        Self(name: "Claude", processes: ["claude"]),
        Self(name: "curl", processes: ["curl"])
    ]
}

struct InterfaceReading: Equatable {
    let name: String
    let received: UInt64
    let sent: UInt64

    static func read() -> [Self] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var result: [Self] = []
        var cursor = head
        while let item = cursor?.pointee {
            cursor = item.ifa_next
            guard item.ifa_flags & UInt32(IFF_UP) != 0, item.ifa_addr?.pointee.sa_family == sa_family_t(AF_LINK),
                  let data = item.ifa_data?.assumingMemoryBound(to: if_data.self).pointee else { continue }
            let name = String(cString: item.ifa_name)
            guard name.hasPrefix("en") || name.hasPrefix("utun") else { continue }
            result.append(Self(name: name, received: UInt64(data.ifi_ibytes), sent: UInt64(data.ifi_obytes)))
        }
        return result.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}

struct Rate: Identifiable {
    let id = UUID()
    var down: Double = 0
    var up: Double = 0

    private static let formatter = ByteCountFormatStyle(
        style: .file,
        allowedUnits: [.bytes, .kb, .mb, .gb, .tb],
        spellsOutZero: false
    ).locale(Locale(identifier: "ru_RU"))

    static func bytes(_ value: Double) -> String {
        formatter.format(Int64(clamping: UInt64(max(0, value))))
    }
}

@MainActor
final class LiveTraffic: ObservableObject {
    @Published private(set) var history = [Rate]()
    @Published private(set) var interfaces: [String] = []
    @Published var device = "" {
        didSet {
            if device != oldValue {
                history = []
                previous = [:]
            }
        }
    }
    private var previous: [String: InterfaceReading] = [:]
    private var last = Date()
    private var observers = 0
    private var timer: Timer?

    init() {
        tick()
    }

    func beginObserving() {
        observers += 1
        if observers == 1 {
            tick()
            let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated { self?.tick() }
            }
            timer.tolerance = 0.1
            RunLoop.main.add(timer, forMode: .common)
            self.timer = timer
        }
    }

    func endObserving() {
        observers = max(0, observers - 1)
        if observers == 0 {
            timer?.invalidate()
            timer = nil
        }
    }

    func tick() {
        let now = Date()
        let duration = now.timeIntervalSince(last)
        let readings = InterfaceReading.read()
        let names = readings.map(\.name)
        if names != interfaces { interfaces = names }
        if !device.isEmpty && !names.contains(device) { device = "" }
        var rate = Rate()
        for reading in readings where device.isEmpty ? reading.name.hasPrefix("en") : device == reading.name {
            guard let before = previous[reading.name], duration > 0 else { continue }
            // if_data counters on macOS wrap at 32 bits.
            func delta(_ new: UInt64, _ old: UInt64) -> Double {
                let wrapped = new < old && old > 0xf0000000
                return new >= old || wrapped ? Double((new &- old) & 0xffffffff) / duration : 0
            }
            rate.down += delta(reading.received, before.received)
            rate.up += delta(reading.sent, before.sent)
        }
        if duration > 8 { history.removeAll() }
        previous = Dictionary(readings.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        last = now
        history = Array((history + [rate]).suffix(60))
    }
}

@MainActor
final class TrafficModel: ObservableObject {
    @Published var groups: [WatchGroup] = WatchGroup.initial
    @Published var selected = ""
    let live = LiveTraffic()
    let filter = FilterControl()
    private let storage = "KKTunStoreGroups"

    init() {
        if let data = UserDefaults.standard.data(forKey: storage),
           let saved = try? JSONDecoder().decode([WatchGroup].self, from: data) { groups = saved }
        selected = groups.first?.name ?? ""
        filter.check(force: true)
    }

    var group: WatchGroup? { groups.first { $0.name == selected } }

    func syncRules() {
        for rule in filter.status.rules {
            let item = WatchGroup(name: rule.group, processes: rule.processes)
            if let i = groups.firstIndex(where: { $0.name == rule.group }) {
                if groups[i] != item { groups[i] = item }
            } else { groups.append(item) }
        }
        if selected.isEmpty { selected = groups.first?.name ?? "" }
    }

    func save(_ items: [WatchGroup], selection: String) throws {
        guard !filter.busy, items.count <= 16 else { throw BarError("Доступно до 16 групп. Дождитесь окончания настройки.") }
        guard Set(items.map { $0.name.lowercased() }).count == items.count,
              items.allSatisfy({ !$0.name.isEmpty && $0.name.count <= 32 && !$0.name.contains("/") &&
                  !$0.processes.isEmpty && $0.processes.count <= 12 && Set($0.processes).count == $0.processes.count &&
                  $0.processes.allSatisfy { !$0.isEmpty && $0.utf8.count <= Int(MAXCOMLEN) &&
                      !$0.contains("/") && !$0.allSatisfy(\.isNumber) && !$0.hasPrefix("-") }
              }) else { throw BarError("Укажите уникальное название до 32 символов и 1–12 имён процессов без путей и повторов, до 16 байт каждое.") }
        for rule in filter.status.rules {
            guard items.contains(where: { $0.name == rule.group && $0.processes == rule.processes }) else {
                throw BarError("Сначала отключите правило этой группы.")
            }
        }
        UserDefaults.standard.set(try JSONEncoder().encode(items), forKey: storage)
        groups = items
        selected = selection
    }
}
