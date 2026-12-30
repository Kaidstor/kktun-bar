import SwiftUI

private extension AuditFlow.Reason {
    var title: String {
        switch self {
        case .direct: "Прямой выход"
        case .mixed: "VPN в обход моста"
        case .unexpectedRoute: "Отклонение от маршрута"
        }
    }
}

extension AuditRule {
    var title: String {
        if let root, let process { return root + " → " + process }
        if let root { return "Запущено из " + root }
        return process ?? "Все процессы группы"
    }

    var details: String {
        let parts = [route?.title, port.map { "Порт \($0)" }, ip ?? domain, reason?.title].compactMap { $0 }
        return parts.isEmpty ? "Все маршруты и порты" : parts.joined(separator: " · ")
    }
}

struct AuditRuleEditor: View {
    let group: WatchGroup
    let rules: [AuditRule]
    let index: Int?
    let fromHistory: Bool
    let save: ([AuditRule]) throws -> Void
    let close: () -> Void

    @State private var root: String?
    @State private var process: String
    @State private var route: AuditRoute?
    @State private var port: String
    @State private var address: String
    @State private var reason: AuditFlow.Reason?
    @State private var error: String?
    @State private var deleting = false

    init(group: WatchGroup, rules: [AuditRule], index: Int?, suggestion: AuditFlow? = nil,
         save: @escaping ([AuditRule]) throws -> Void, close: @escaping () -> Void) {
        self.group = group
        self.rules = rules
        self.index = index
        fromHistory = suggestion != nil
        self.save = save
        self.close = close
        let rule: AuditRule
        if let index {
            rule = rules[index]
        } else if let flow = suggestion {
            rule = AuditRule(root: flow.root, process: flow.process, route: flow.route, port: flow.port,
                             ip: flow.address, reason: flow.reason)
        } else {
            rule = AuditRule()
        }
        _root = State(initialValue: rule.root)
        _process = State(initialValue: rule.process ?? "")
        _route = State(initialValue: rule.route)
        _port = State(initialValue: rule.port.map(String.init) ?? "")
        _address = State(initialValue: rule.ip ?? rule.domain ?? "")
        _reason = State(initialValue: rule.reason)
    }

    private func submit(remove: Bool = false) {
        do {
            var next = rules
            if remove, let index {
                next.remove(at: index)
            } else {
                let name = process.trimmingCharacters(in: .whitespacesAndNewlines)
                let host = address.trimmingCharacters(in: .whitespacesAndNewlines)
                let number = port.trimmingCharacters(in: .whitespacesAndNewlines)
                guard number.isEmpty || Int(number) != nil else { throw BarError("Нужен номер порта от 1 до 65535.") }
                let ip = AuditDestination.ip(host)
                let rule = try AuditRule(root: root, process: name.isEmpty ? nil : name, route: route,
                                         port: Int(number), ip: ip, domain: ip == nil && !host.isEmpty ? host : nil,
                                         reason: reason).validated()
                if let index { next[index] = rule } else { next.append(rule) }
                guard Set(next).count == next.count else { throw BarError("Такое исключение уже есть в группе.") }
                guard next.count <= 32 else { throw BarError("В группе уже 32 составных исключения.") }
            }
            try save(next)
        } catch {
            self.error = (error as? BarError)?.description ?? "Не удалось изменить исключение."
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Button(action: close) {
                    Image(systemName: "chevron.left").frame(width: 20, height: 24).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel("Назад без сохранения")
                Text(index.map { "Исключение №\($0 + 1)" } ?? "Новое исключение").font(.headline)
                Spacer()
                Text(group.name).foregroundStyle(.secondary).lineLimit(1)
            }
            Text("Предупреждение скроется, только если совпадут все заданные условия. Пустые поля не ограничивают правило.")
                .font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Источник")
                    Picker("Основной процесс", selection: $root) {
                        Text("Вся группа").tag(String?.none)
                        ForEach(group.processes, id: \.self) { Text($0).tag(Optional($0)) }
                        if let root, !group.processes.contains(root) {
                            Text("\(root) (вне группы)").tag(Optional(root))
                        }
                    }
                    .labelsHidden()
                }
                GridRow {
                    Text("Процесс")
                    TextField("Любой, например curl", text: $process).accessibilityLabel("Процесс соединения")
                }
                Divider().gridCellUnsizedAxes(.horizontal)
                GridRow {
                    Text("Маршрут")
                    Picker("Маршрут", selection: $route) {
                        Text("Любой").tag(AuditRoute?.none)
                        ForEach(AuditRule.routes, id: \.self) { Text($0.title).tag(Optional($0)) }
                    }
                    .labelsHidden()
                }
                GridRow {
                    Text("Порт")
                    TextField("Любой", text: $port).accessibilityLabel("Удалённый порт")
                }
                GridRow {
                    Text("Адрес")
                    TextField("IP или домен", text: $address).accessibilityLabel("IP или домен")
                }
                Divider().gridCellUnsizedAxes(.horizontal)
                GridRow {
                    Text("Причина")
                    Picker("Причина предупреждения", selection: $reason) {
                        Text("Любая").tag(AuditFlow.Reason?.none)
                        ForEach(AuditFlow.Reason.allCases, id: \.self) { Text($0.title).tag(Optional($0)) }
                    }
                    .labelsHidden()
                }
            }
            .padding(12)
            .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 12))
            if let error {
                Text(error).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if AuditDestination.domain(address) != nil {
                Text("Если имя соединения неизвестно, проверяется IP по DNS. На общем IP могут быть другие сайты.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Text(fromHistory ? "Трафик останется во вкладке «Все». Блокировка не изменится."
                             : "Изменения вступят в силу после сохранения правил группы.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                if index != nil {
                    Button(role: .destructive) { deleting = true } label: { Label("Удалить", systemImage: "trash") }
                        .confirmationDialog("Удалить исключение?", isPresented: $deleting) {
                            Button("Удалить", role: .destructive) { submit(remove: true) }
                            Button("Отмена", role: .cancel) {}
                        }
                }
                Spacer()
                Button("Отмена", action: close).keyboardShortcut(.cancelAction)
                Button(fromHistory ? "Сохранить" : "Готово") { submit() }.keyboardShortcut(.defaultAction)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}
