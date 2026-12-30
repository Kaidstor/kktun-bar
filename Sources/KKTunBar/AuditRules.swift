import SwiftUI

struct AuditRules: View {
    let group: WatchGroup
    let model: Monitor
    let save: (WatchChange) throws -> Void
    let close: () -> Void
    @State private var direct: Bool
    @State private var mixed: Bool
    @State private var rules: [AuditRule]
    @State private var editingRule: Int?
    @State private var children: ChildAlerts
    @State private var exceptions: String
    @State private var ips: [String]
    @State private var domains: [String]
    @State private var showingDestinations = false
    @State private var error: String?
    @State private var protection = false

    init(group: WatchGroup, model: Monitor, save: @escaping (WatchChange) throws -> Void, close: @escaping () -> Void) {
        self.group = group
        self.model = model
        self.save = save
        self.close = close
        _direct = State(initialValue: group.auditDirect != .allow)
        _mixed = State(initialValue: group.auditMixed != .allow)
        _rules = State(initialValue: group.rules)
        _children = State(initialValue: group.auditChildren ?? .all)
        _exceptions = State(initialValue: group.ignoreChildProcesses?.joined(separator: ", ") ?? "")
        _ips = State(initialValue: group.ignoreIPs ?? [])
        _domains = State(initialValue: group.ignoreDomains ?? [])
    }

    private func apply() {
        let names = exceptions.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        do {
            try save(WatchChange(action: .edit, name: group.name, auditChildren: children,
                                 auditMixed: mixed ? .warn : .allow, auditDirect: direct ? .warn : .allow,
                                 ignoreRules: rules == group.rules ? nil : rules,
                                 ignoreChildProcesses: names, ignoreIPs: ips, ignoreDomains: domains))
            close()
        } catch {
            self.error = (error as? BarError)?.description ?? "Не удалось сохранить правила"
        }
    }

    var body: some View {
        if protection {
            ProtectionView(model: model, group: group.name) { protection = false }
        } else if showingDestinations {
            destinations
        } else if let editingRule {
            AuditRuleEditor(group: group, rules: rules, index: editingRule < rules.count ? editingRule : nil,
                            save: { rules = $0; error = nil; self.editingRule = nil },
                            close: { self.editingRule = nil })
        } else {
            warnings
        }
    }

    private var destinations: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Button { showingDestinations = false } label: {
                    Image(systemName: "chevron.left").frame(width: 20, height: 24).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel("К правилам группы")
                Text("IP и домены · \(group.name)").font(.headline).lineLimit(1)
            }
            Text("Чтобы добавить адрес, нажмите «Исключить…» в строке обхода. Удаление вступит в силу после сохранения правил.")
                .font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(ips + domains, id: \.self) { value in
                        HStack(spacing: 8) {
                            Image(systemName: ips.contains(value) ? "number" : "globe").foregroundStyle(.secondary)
                            Text(value).lineLimit(2).truncationMode(.middle).help(value)
                            Spacer(minLength: 4)
                            Button {
                                ips.removeAll { $0 == value }
                                domains.removeAll { $0 == value }
                            } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.plain).accessibilityLabel("Снять исключение для \(value)")
                        }
                        Divider()
                    }
                    if ips.isEmpty && domains.isEmpty { Text("Нет исключений").foregroundStyle(.secondary) }
                }
                .padding(.trailing, 4)
            }
            .frame(height: 190)
            HStack {
                Spacer()
                Button("К правилам") { showingDestinations = false }.keyboardShortcut(.defaultAction)
            }
        }
    }

    private var warnings: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Button(action: close) {
                    Image(systemName: "chevron.left").frame(width: 20, height: 24).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Назад без сохранения")
                Text("Правила · \(group.name)").font(.headline).lineLimit(1)
                Spacer()
                Button("Блокировка") { protection = true }.buttonStyle(.link)
            }
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                Text("Считать обходом").font(.headline)
                if group.expected == .any {
                    Toggle("Прямой выход в интернет", isOn: $direct)
                    Toggle("VPN в обход моста KKTun", isOn: $mixed)
                } else {
                    Text("Отклонение от маршрута «\(group.expected.title)»")
                    Text("Маршрут можно изменить в настройках группы.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                Text("Дочерние процессы").font(.headline)
                Picker("Дочерние процессы", selection: $children) {
                    ForEach(ChildAlerts.allCases, id: \.self) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .labelsHidden().pickerStyle(.radioGroup)
                TextField("Исключения, например ssh, git", text: $exceptions)
                    .accessibilityLabel("Исключения").disabled(children == .none)
                Text("Имена через запятую. Указанные команды и их потомки останутся во вкладке «Все» без предупреждений.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Составные исключения").font(.headline)
                    Spacer()
                    Button { editingRule = rules.count } label: {
                        Label("Добавить", systemImage: "plus.circle")
                    }
                    .buttonStyle(.link)
                }
                if rules.isEmpty {
                    Text("Можно задать процесс, маршрут, порт и адрес в одном правиле.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else {
                    ScrollView {
                        VStack(spacing: 4) {
                            ForEach(Array(rules.enumerated()), id: \.offset) { i, rule in
                                Button { editingRule = i } label: {
                                    HStack(spacing: 8) {
                                        Text("\(i + 1)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                            .frame(width: 20, height: 20).background(.quaternary, in: Circle())
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text(rule.title).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                                            Text(rule.details).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                        }
                                        Spacer(minLength: 0)
                                        Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
                                    }
                                    .padding(.horizontal, 10).frame(height: 50)
                                    .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 10))
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain).help(rule.expression)
                            }
                        }
                    }
                    .frame(height: rules.count == 1 ? 50 : 104)
                }
            }
            Divider()
            Button { showingDestinations = true } label: {
                HStack {
                    Label("IP и домены", systemImage: "globe")
                    Spacer()
                    Text("\(ips.count + domains.count)").foregroundStyle(.secondary)
                    Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if let error {
                Text(error).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            HStack {
                Text("Изменятся только предупреждения.").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Сохранить", action: apply).keyboardShortcut(.defaultAction)
            }
        }
    }
}
