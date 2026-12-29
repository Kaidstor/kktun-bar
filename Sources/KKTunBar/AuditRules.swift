import SwiftUI

struct AuditRules: View {
    let group: WatchGroup
    let model: Monitor
    let save: (WatchChange) throws -> Void
    let close: () -> Void
    @State private var direct: Bool
    @State private var mixed: Bool
    @State private var children: ChildAlerts
    @State private var exceptions: String
    @State private var error: String?
    @State private var protection = false

    init(group: WatchGroup, model: Monitor, save: @escaping (WatchChange) throws -> Void, close: @escaping () -> Void) {
        self.group = group
        self.model = model
        self.save = save
        self.close = close
        _direct = State(initialValue: group.auditDirect != .allow)
        _mixed = State(initialValue: group.auditMixed != .allow)
        _children = State(initialValue: group.auditChildren ?? .all)
        _exceptions = State(initialValue: group.ignoreChildProcesses?.joined(separator: ", ") ?? "")
    }

    private func apply() {
        let names = exceptions.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        do {
            try save(WatchChange(action: .edit, name: group.name, auditChildren: children,
                                 auditMixed: mixed ? .warn : .allow, auditDirect: direct ? .warn : .allow,
                                 ignoreChildProcesses: names))
            close()
        } catch {
            self.error = (error as? BarError)?.description ?? "Не удалось сохранить правила"
        }
    }

    var body: some View {
        if protection {
            ProtectionView(model: model, group: group.name) { protection = false }
        } else {
            warnings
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
