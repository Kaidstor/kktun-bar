#if STORE_DIAGNOSTICS
import AppKit

@MainActor
enum StoreDiagnostics {
    static func run(_ action: String) async {
        let control = FilterControl()
        let group = WatchGroup(name: "Network check", processes: ["kkbar-probe"])
        do {
            let status = await control.read(history: true)
            guard status.rules.allSatisfy({ $0.group == group.name && $0.processes == group.processes }) else {
                throw BarError("Найдены другие правила. Проверка остановлена.")
            }
            switch action {
            case "--diagnose-install":
                guard status.state == .off else { throw BarError("Уже включено") }
                try await FilterInstaller().activate()
                print("Verified installed extension")
            case "--diagnose-version":
                try await FilterInstaller().verifyInstalled()
                print("Version matches")
            case "--diagnose-stop":
                if !status.rules.isEmpty { try await control.apply(nil, groups: []) }
            case "--diagnose-observe", "--diagnose-protect":
                try await FilterInstaller().verifyInstalled()
                guard status.state == .off || status.state == .active else { throw BarError("Состояние не подтверждено") }
                let mode: BlockMode = action == "--diagnose-observe" ? .monitor : .bridge
                let request = BlockChange(group: group.name, mode: mode, children: .off,
                                          allowedIPs: ["100.64.42.0/24"], allowLocal: true)
                try await control.apply(request, groups: [group])
            case "--diagnose-status": break
            default: throw BarError("Неизвестная проверка")
            }
            let current = await control.read(history: true)
            print("State", current.state.rawValue, "Rules", current.rules.count, "Unknown", current.unidentified ?? 0)
            for flow in current.flows where flow.group == group.name {
                print(flow.process, flow.port ?? 0, flow.route.rawValue, flow.inbound, flow.outbound)
            }
            for denied in current.events ?? [] where denied.group == group.name {
                print("Stopped", denied.process, denied.port ?? 0, denied.reason?.rawValue ?? "")
            }
            exit(0)
        } catch { print(String(describing: error)); exit(1) }
    }
}
#endif
