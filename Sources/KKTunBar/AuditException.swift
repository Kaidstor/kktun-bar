import SwiftUI

struct AuditException: View {
    let row: AuditFlow
    let group: WatchGroup
    let save: (WatchChange) throws -> Void
    let close: () -> Void
    @State private var section: Int
    @State private var domain: String
    @State private var error: String?
    @State private var checking = false
    @State private var composing = false
    @State private var lookup: Task<Void, Never>?

    init(row: AuditFlow, group: WatchGroup, suggested: String?,
         save: @escaping (WatchChange) throws -> Void, close: @escaping () -> Void) {
        self.row = row
        self.group = group
        self.save = save
        self.close = close
        let matched = row.ignoredBy?.hasPrefix("ip:") == true ? nil : row.destinationException
        let name = matched ?? row.hostname ?? suggested ?? ""
        _domain = State(initialValue: name)
        _section = State(initialValue: name.isEmpty || row.ignoredBy?.hasPrefix("ip:") == true ? 0 : 1)
    }

    private var ip: String? { AuditDestination.ip(row.address) }
    private var input: String { domain.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var value: String? { section == 0 ? ip : AuditDestination.domain(input) }
    private var entries: [String] { (section == 0 ? group.ignoreIPs : group.ignoreDomains) ?? [] }
    private var removing: Bool { value.map(entries.contains) == true }

    private func submit() {
        guard let value else {
            error = section == 0 ? "Не удалось определить IP" : "Укажите домен без протокола, пути и порта"
            return
        }
        let list = removing ? entries.filter { $0 != value } : entries + [value]
        let change = WatchChange(action: .edit, name: group.name,
                                 ignoreIPs: section == 0 ? list : nil, ignoreDomains: section == 1 ? list : nil)
        if section == 1 && !removing {
            if let hostname = row.hostname {
                guard AuditDestination.domain(hostname) == value else {
                    error = "У соединения другое имя. Выберите его или исключите IP."
                    return
                }
            } else {
                checking = true
                lookup = Task {
                    let addresses = await Task.detached(priority: .utility) { AuditDestination.resolve(value) }.value
                    guard !Task.isCancelled else { return }
                    checking = false
                    guard let ip, addresses.contains(ip) else {
                        error = "DNS не подтвердил этот IP для домена. Проверьте имя или выберите «IP-адрес»."
                        return
                    }
                    commit(change)
                }
                return
            }
        }
        commit(change)
    }

    private func commit(_ change: WatchChange) {
        do {
            try save(change)
            close()
        } catch {
            self.error = (error as? BarError)?.description ?? "Не удалось сохранить исключение"
        }
    }

    var body: some View {
        if composing || row.ruleIndex != nil {
            AuditRuleEditor(group: group, rules: group.rules, index: row.ruleIndex, suggestion: row,
                            save: { rules in
                                try save(WatchChange(action: .edit, name: group.name, ignoreRules: rules))
                                close()
                            }, close: {
                                if composing { composing = false } else { close() }
                            })
        } else {
            addressForm
        }
    }

    private var addressForm: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Button(action: close) {
                    Image(systemName: "chevron.left").frame(width: 20, height: 24).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel("Назад без сохранения")
                Text("Исключение · \(group.name)").font(.headline).lineLimit(1)
            }
            VStack(alignment: .leading, spacing: 5) {
                Text(row.origin).font(.headline).lineLimit(1)
                Text(row.address).monospaced().textSelection(.enabled)
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 10))
            if row.destinationException == nil {
                Button { composing = true } label: {
                    Label("Выбрать процесс, маршрут и порт…", systemImage: "slider.horizontal.3")
                }
                .buttonStyle(.link).disabled(checking)
                Divider()
            }
            SectionTabs(section: $section, labels: ["IP-адрес", "Домен"])
                .disabled(checking)
            if section == 1 {
                TextField("Например, api.example.org", text: $domain)
                    .textFieldStyle(.roundedBorder).disabled(checking).accessibilityLabel("Домен")
                Text("Для соединений без имени панель сверяет IP с DNS домена. На общем IP можно пропустить предупреждения о других сайтах.")
                    .foregroundStyle(.secondary)
            } else {
                Text("Правило действует для этого IP на всех портах и для всех процессов группы, включая дочерние команды.")
                    .foregroundStyle(.secondary)
            }
            if let error { Text(error).foregroundStyle(.orange) }
            Divider()
            Text("Изменятся только предупреждения. Трафик останется во вкладке «Все». Блокировка не изменится.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Отмена", action: close).keyboardShortcut(.cancelAction)
                Button(checking ? "Проверка DNS…" : removing ? "Снять исключение" : "Исключить", action: submit)
                    .keyboardShortcut(.defaultAction).disabled(checking || (section == 1 && input.isEmpty))
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .onChange(of: section) {
            lookup?.cancel()
            checking = false
            error = nil
        }
        .onChange(of: domain) { error = nil }
        .onDisappear { lookup?.cancel() }
    }
}
