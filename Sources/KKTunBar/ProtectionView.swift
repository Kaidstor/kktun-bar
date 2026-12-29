import SwiftUI

struct ProtectionButton: View {
    @ObservedObject var filter: FilterControl
    let open: () -> Void

    var body: some View {
        let state = filter.status.state
        Button(action: open) {
            HStack(spacing: 9) {
                Image(systemName: state == .active ? "lock.fill" : "lock.open")
                    .font(.title3).frame(width: 19)
                    .foregroundStyle(state == .active ? Color.green : Color.secondary)
                Text("Блокировка").font(.headline)
                Spacer()
                Text(label).font(.subheadline)
                    .foregroundStyle(state == .unconfirmed ? Color.orange : Color.secondary)
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(filter.status.message)
    }

    private var label: String {
        switch filter.status.state {
        case .off: "Выключена"
        case .pending: "Настраивается…"
        case .active: "Групп · \(filter.status.rules.count)"
        case .unavailable: "Недоступна"
        case .unconfirmed: "Нет подтверждения"
        }
    }
}

struct ProtectionView: View {
    @ObservedObject var model: Monitor
    @ObservedObject private var filter: FilterControl
    @State private var selected: String
    @State private var history = false
    @State private var confirming = false
    let close: () -> Void

    init(model: Monitor, group: String? = nil, close: @escaping () -> Void) {
        self.model = model
        filter = model.filter
        _history = State(initialValue: model.initialBlockHistory)
        _selected = State(initialValue: group ?? model.filter.status.rules.first?.group ?? model.snapshot.enabled.first?.id ?? "")
        self.close = close
    }

    private var groups: [String] {
        let names = model.snapshot.enabled.map(\.id)
        return names + filter.status.rules.map(\.group).filter { !names.contains($0) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 9) {
                Button(action: { if history { history = false } else { close() } }) {
                    Image(systemName: "chevron.left").frame(width: 20, height: 24).contentShape(Rectangle())
                }.accessibilityLabel("Назад")
                Text(history ? "Заблокировано" : "Блокировка").font(.headline)
                Spacer()
                if !history {
                    Button { history = true } label: {
                        Label("История", systemImage: "clock.arrow.circlepath")
                    }.foregroundStyle(Color.accentColor)
                }
            }.buttonStyle(.plain)
            Divider()
            if history {
                blocked
            } else if !groups.isEmpty {
                Picker("Группа", selection: $selected) {
                    ForEach(groups, id: \.self) { Text($0).tag($0) }
                }
                .disabled(filter.busy)
                let group = model.snapshot.enabled.first { $0.id == selected }?.group
                let current = filter.status.rules.first { $0.group == selected }
                BlockEditor(model: model, filter: filter, group: group, rule: current, name: selected)
                    .id(selected)
                    .onChange(of: groups) { _, names in if !names.contains(selected) { selected = names.first ?? "" } }
            } else {
                Text("Сначала включите слежение за группой.")
            }
            if !history, !filter.status.rules.isEmpty {
                Button("Отключить блокировку всех групп", role: .destructive) { confirming = true }
                    .buttonStyle(.link).disabled(filter.busy)
                    .confirmationDialog("Отключить сетевой фильтр KKTun Bar?", isPresented: $confirming) {
                        Button("Отключить все группы", role: .destructive) {
                            Task { try? await filter.apply(nil, groups: []) }
                        }
                    }
            }
        }
        .onAppear {
            filter.beginUIObserving()
            filter.check(force: true)
        }
        .onDisappear {
            filter.endUIObserving()
        }
    }

    @ViewBuilder private var blocked: some View {
        let events = filter.status.events ?? []
        if events.isEmpty {
            Text("Нет записей о блокировках").font(.headline)
            Text(filter.status.message).foregroundStyle(.secondary)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(events.reversed()) { event in
                        HStack {
                            Text(event.group + " · " + event.process).font(.headline).lineLimit(1)
                            Spacer()
                            Text(event.time.formatted(date: .omitted, time: .standard)).monospacedDigit()
                        }
                        if let reason = event.reason {
                            Text(reason.title).fixedSize(horizontal: false, vertical: true)
                        }
                        Text(event.summary).font(.caption).foregroundStyle(.secondary)
                        Divider()
                    }
                }
            }.frame(height: 282)
        }
        Text("Последние 64 блокировки с момента запуска фильтра. Адреса и содержимое запросов не сохраняются.")
            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}

private struct BlockEditor: View {
    let model: Monitor
    @ObservedObject var filter: FilterControl
    let group: WatchGroup?
    let rule: BlockRule?
    let name: String
    @State private var mode = BlockMode.off
    @State private var children = ChildBlock.inherit
    @State private var exceptions = ""
    @State private var allowLocal = false
    @State private var addresses = ""
    @State private var issue: String?

    private var hint: String {
        switch mode {
        case .off: "Соединения группы не ограничиваются. Предупреждения настраиваются отдельно."
        case .noDirect: "Разрешены соединения внутри Mac и через подтверждённый VPN. Если macOS ещё не указала маршрут, фильтр остановит соединение даже при включённом VPN."
        case .bridge: "Разрешён TCP к 127.0.0.1 на портах 10819 и 10820, а также ваши исключения."
        }
    }

    private var names: [String] {
        if mode == .off || children == .off { return [] }
        return exceptions.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private var ips: [String] {
        addresses.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    private var changed: Bool {
        mode != (rule?.mode ?? .off) || (mode != .off &&
            (children != (rule?.children ?? .inherit) || names != (rule?.exceptions ?? []) ||
             allowLocal != (rule?.allowLocal ?? false) || ips != (rule?.allowedIPs ?? [])))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("Режим блокировки", selection: $mode) {
                ForEach(BlockMode.allCases, id: \.self) { option in
                    Text(option.title).tag(option).disabled(group == nil && option != .off)
                }
            }.labelsHidden().pickerStyle(.radioGroup)
            Text(hint).foregroundStyle(.secondary).font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
            if mode != .off {
                Divider()
                Picker("Дочерние", selection: $children) {
                    ForEach(ChildBlock.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                if children != .off {
                    TextField("Исключения, например git, ssh", text: $exceptions)
                        .accessibilityLabel("Без блокировки")
                    Text("Команды из списка и их потомки не блокируются.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Toggle("Разрешить локальную сеть", isOn: $allowLocal)
                    .help("Разрешает частные и локальные IPv4 и IPv6, в том числе другие локальные прокси.")
                if allowLocal {
                    Text("Другие локальные прокси тоже смогут пересылать запросы.")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                TextField("IP и подсети, например 100.64.42.0/24", text: $addresses)
                    .accessibilityLabel("Разрешённые адреса через запятую")
                    .help("Адреса назначения через запятую. Разрешаются любые порты.")
                Text("Только новые соединения. Правило сохранится в macOS после выхода из панели.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .disabled(filter.busy || filter.status.state == .unavailable)
        if let message = issue ?? filter.error ?? filter.status.detail {
            Text(message).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        }
        if let rule, rule.processes != group?.processes {
            Text("В macOS сохранены другие процессы: " + rule.processes.joined(separator: ", ") + ". Отключите старое правило.")
                .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        }
        if let n = filter.status.unidentified, n > 0 {
            Text("Не удалось определить процесс у \(n) соединений. Они пропущены.")
                .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        }
        Divider()
        HStack {
            if filter.busy { ProgressView().controlSize(.small) }
            Text(filter.busy ? "Ждём macOS…" : "Сейчас · " + current)
                .font(.caption).foregroundStyle(.secondary)
            Spacer()
            Button(actionTitle) {
                issue = nil
                let change = BlockChange(group: name, mode: mode, children: mode == .off ? .inherit : children, exceptions: names,
                                         allowedIPs: mode == .off ? [] : ips, allowLocal: mode != .off && allowLocal)
                Task {
                    do { try await model.setProtection(change, original: group) }
                    catch { issue = (error as? BarError)?.description ?? error.localizedDescription }
                }
            }
            .disabled(filter.busy || filter.status.state == .unavailable || (!changed && !retry))
        }
        .onChange(of: rule, initial: true) { _, rule in
            mode = rule?.mode ?? .off
            children = rule?.children ?? .inherit
            exceptions = rule?.exceptions.joined(separator: ", ") ?? ""
            addresses = rule?.allowedIPs?.joined(separator: ", ") ?? ""
            allowLocal = rule?.allowLocal ?? false
            issue = nil
        }
    }

    private var retry: Bool {
        filter.status.state == .unconfirmed && rule != nil && mode != .off
    }

    private var actionTitle: String {
        if retry { return "Повторить" }
        if mode == .off { return rule == nil ? "Применить" : "Выключить" }
        return rule == nil ? "Включить…" : "Применить"
    }

    private var current: String {
        switch filter.status.state {
        case .unconfirmed: return "нет подтверждения"
        case .unavailable: return "недоступна"
        default: return rule?.mode.title ?? "выключена"
        }
    }
}
