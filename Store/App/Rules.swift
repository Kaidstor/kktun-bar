import SwiftUI

private func names(_ value: String) -> [String] {
    value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
}

struct EditGroup: View {
    @ObservedObject var model: TrafficModel
    let item: WatchGroup
    let original: String?
    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var processes = ""
    @State private var message: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(original == nil ? "Новая группа" : "Изменить группу").font(.title2.bold())
            TextField("Название группы", text: $title)
            TextField("Имена процессов через запятую", text: $processes)
            Text("Используйте имена исполняемых файлов с учётом регистра, например curl или git. Сохранение группы само по себе не запускает фильтр.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let message { Text(message).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Сохранить") {
                    let group = WatchGroup(name: title.trimmingCharacters(in: .whitespacesAndNewlines), processes: names(processes))
                    var next = model.groups
                    if let i = next.firstIndex(where: { $0.name == original }) { next[i] = group }
                    else { next.append(group) }
                    do { try model.save(next, selection: group.name); dismiss() }
                    catch { message = String(describing: error) }
                }.keyboardShortcut(.defaultAction)
            }
        }.padding(26).frame(width: 440).onAppear { title = item.name; processes = item.processes.joined(separator: ", ") }
    }
}

struct RuleForm: View {
    @ObservedObject var model: TrafficModel
    @ObservedObject var filter: FilterControl
    let group: WatchGroup
    let rule: BlockRule?
    @State private var mode = BlockMode.monitor
    @State private var children = ChildBlock.inherit
    @State private var exceptions = ""
    @State private var allowLocal = false
    @State private var addresses = ""
    @State private var failure: String?
    @State private var confirm = false

    private var explanation: String {
        switch mode {
        case .off: "Снимет ограничение и остановит наблюдение за этой группой."
        case .monitor: "Показывает новые соединения, порты и объём данных. Ничего не блокирует."
        case .bridge: "Разрешает TCP к мосту на 127.0.0.1, порты 10819 и 10820, и ваши исключения. Другие подключения группы блокируются."
        case .noDirect: "Разрешает соединения внутри Mac и через подтверждённый туннель. Если macOS не указала маршрут, подключение блокируется даже при работающем VPN."
        }
    }
    private var blocking: Bool { mode == .bridge || mode == .noDirect }
    private var change: BlockChange {
        BlockChange(group: group.name, mode: mode, children: mode == .off ? .inherit : children,
                    exceptions: mode == .off || children == .off ? [] : names(exceptions),
                    allowedIPs: blocking ? names(addresses) : [], allowLocal: blocking && allowLocal)
    }
    private var changed: Bool {
        if let rule {
            return rule.mode != mode || rule.children != children || rule.exceptions != change.exceptions ||
                (rule.allowLocal ?? false) != change.allowLocal || (rule.allowedIPs ?? []) != change.allowedIPs ||
                filter.status.state != .active
        }
        return mode != .off
    }

    private func apply() {
        let request = change
        failure = nil
        Task {
            do { try await filter.apply(request, groups: model.groups) }
            catch { failure = filter.error ?? String(describing: error) }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            Picker("Режим", selection: $mode) {
                Text("Выключено").tag(BlockMode.off)
                ForEach([BlockMode.monitor, .noDirect, .bridge], id: \.self) { Text($0.title).tag($0) }
            }.pickerStyle(.segmented).labelsHidden()
            Text(explanation).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if mode != .off {
                HStack(spacing: 16) {
                    Picker("Дочерние команды", selection: $children) {
                        Text("Как у группы").tag(ChildBlock.inherit)
                        if mode == .bridge { Text("Запрет прямого выхода").tag(ChildBlock.noDirect) }
                        Text("Пропускать").tag(ChildBlock.off)
                    }.frame(maxWidth: 350)
                    if children != .off {
                        TextField("Исключения, например git, ssh", text: $exceptions)
                            .help("Указанные дочерние процессы и их потомки исключаются из правила этой группы")
                    }
                }
            }
            if blocking {
                HStack(spacing: 16) {
                    Toggle("Разрешить локальную сеть", isOn: $allowLocal)
                        .help("Включая адреса этого Mac, частные и локальные IPv4 и IPv6. Другие локальные прокси тоже станут доступны.")
                    TextField("IP и подсети, например 100.64.42.0/24", text: $addresses)
                        .help("Адреса назначения через запятую. Разрешаются любые порты.")
                }
            }
            Divider()
            Label("Фильтр macOS обрабатывает новые подключения только на этом Mac. Содержимое запросов и IP-адреса в журнал не записываются. Правила действуют и после закрытия панели.",
                  systemImage: "lock.shield").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                if filter.busy { ProgressView().controlSize(.small) }
                if filter.busy { Text("Ждём macOS…").foregroundStyle(.secondary) }
                else if filter.status.state == .unconfirmed { Text("Правила не подтверждены").foregroundStyle(.orange) }
                else { Text("Сейчас · " + (rule?.mode.title ?? "выключено")).foregroundStyle(.secondary) }
                Spacer()
                if rule != nil && mode != .off {
                    Button("Отключить группу") { mode = .off; apply() }
                }
                Button(mode == .off ? "Выключить" : rule == nil ? "Включить…" : "Применить…") {
                    if mode == .off { apply() } else { confirm = true }
                }.buttonStyle(.borderedProminent).disabled(!changed)
            }
        }.disabled(filter.busy)
        .onChange(of: rule, initial: true) { _, value in
            mode = value?.mode ?? .monitor
            children = value?.children ?? .inherit
            exceptions = value?.exceptions.joined(separator: ", ") ?? ""
            addresses = value?.allowedIPs?.joined(separator: ", ") ?? ""
            allowLocal = value?.allowLocal ?? false
        }
        .onChange(of: mode) { if mode != .bridge && children == .noDirect { children = .inherit } }
        .alert("Применить правило для «\(group.name)»?", isPresented: $confirm) {
            Button("Отмена", role: .cancel) {}
            Button("Применить") { apply() }
        } message: {
            Text(explanation
                 + (blocking && allowLocal ? "\n\nЛокальные адреса разрешены на всех портах. Другие локальные прокси тоже смогут пересылать запросы." : "")
                 + (blocking && !names(addresses).isEmpty ? "\n\nРазрешены на всех портах — " + addresses : "")
                 + "\n\nПри первом запуске разрешите расширение KKTun Bar Filter и добавление сетевого фильтра в macOS. Нераспознанные процессы пропускаются.")
        }
        .alert("Сетевой фильтр", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("Закрыть") {}
        } message: { Text(failure ?? "") }
    }
}
