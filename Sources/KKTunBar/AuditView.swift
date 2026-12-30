import SwiftUI

struct AuditButton: View {
    let report: AuditReport
    let open: () -> Void

    var body: some View {
        let attention = report.alerts > 0 || report.issue != nil
        Button(action: open) {
            HStack(spacing: 9) {
                Image(systemName: attention ? "exclamationmark.shield.fill" : "shield")
                    .font(.title2).foregroundStyle(attention ? Color.orange : Color.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Контроль обхода").font(.headline)
                    Text(report.message).font(.subheadline)
                        .foregroundStyle(attention ? Color.orange : Color.secondary).lineLimit(1)
                }
                Spacer()
                if report.alerts > 0 {
                    Text("\(report.alerts)").font(.headline).monospacedDigit().foregroundStyle(.orange)
                }
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Все порты и дочерние процессы. Маршруты, трафик и последние соединения")
    }
}

struct AuditDetails: View {
    @ObservedObject var model: Monitor
    @AppStorage("showInactiveGroups") private var showInactive = false
    @State private var section = 0
    @State private var confirming = false
    @State private var editing: WatchGroup?
    @State private var destination: (row: AuditFlow, group: WatchGroup, suggested: String?)?
    @State private var names = [String: String]()
    private var report: AuditReport {
        model.snapshot.audit.report(history: section != 0, problem: model.snapshot.problem)
    }

    private func volume(_ bytes: Bytes) -> some View {
        Text("↓ \(Bytes.format(bytes.down))   ↑ \(Bytes.format(bytes.up))")
            .font(.subheadline).monospacedDigit().lineLimit(1).minimumScaleFactor(0.82)
    }

    private func routes(_ report: AuditReport) -> some View {
        let visible = model.snapshot.enabled.filter { provider in
            showInactive || provider.running || (report.processes[provider.id] ?? 0) > 0 ||
                report.totals.contains { $0.group == provider.id }
        }
        return VStack(alignment: .leading, spacing: 10) {
            if visible.isEmpty && report.issue == nil {
                Text("Пока нет активных сеансов").foregroundStyle(.secondary)
            }
            ForEach(visible) { provider in
                let rows = report.totals.filter { $0.group == provider.id }
                let count = report.processes[provider.id] ?? 0
                let children = report.children[provider.id] ?? 0
                HStack(spacing: 6) {
                    Button { editing = provider.group } label: {
                        HStack(spacing: 6) {
                            Text(provider.id).font(.headline).lineLimit(1)
                            Image(systemName: "slider.horizontal.3").font(.subheadline).foregroundStyle(.secondary)
                        }
                        .contentShape(Rectangle())
                    }
                    .accessibilityLabel("Правила для " + provider.id)
                    .buttonStyle(.plain)
                    .help("Настроить, что считать обходом")
                    Spacer()
                    Text("Процессов \(count) · дочерних \(children)").font(.caption).foregroundStyle(.secondary)
                }
                if !provider.group.ruleSummary.isEmpty {
                    Text(provider.group.ruleSummary).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).help(provider.group.ruleSummary)
                }
                if rows.isEmpty {
                    Text(count == 0 ? "Процессы не видны" : "Нет открытых соединений").foregroundStyle(.secondary)
                }
                ForEach(AuditRoute.allCases, id: \.self) { route in
                    ForEach(rows.filter { $0.route == route }, id: \.vpnName) { row in
                        HStack(spacing: 5) {
                            Circle().fill(row.vpnName == nil ? color(route) : Color.purple).frame(width: 6, height: 6)
                            Text(row.title).lineLimit(1)
                            Text("· \(row.active)").foregroundStyle(.secondary).monospacedDigit()
                            Spacer(minLength: 3)
                            volume(row.bytes)
                        }
                        .font(.subheadline)
                        .help("\(row.title) · открыто сейчас \(row.active), всего замечено \(row.connections)")
                    }
                }
                Divider()
            }
        }
        .padding(.trailing, 4)
    }

    private func color(_ route: AuditRoute) -> Color {
        switch route {
        case .bridge: .teal
        case .kkproxy: .indigo
        case .homeKai: .blue
        case .direct: .orange
        default: .secondary
        }
    }

    private func connections(_ report: AuditReport) -> some View {
        let rows = (report.history ?? []).filter { section == 2 || $0.alert }
        return LazyVStack(alignment: .leading, spacing: 8) {
            if rows.isEmpty {
                Text(section == 1 ? "Обходов в истории нет" : "В истории нет соединений")
                    .foregroundStyle(.secondary).padding(.top, 12)
            }
            ForEach(rows) { row in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("\(row.group) · \(row.origin)").font(.headline).lineLimit(1)
                        Spacer()
                        Text(row.lastSeen.formatted(date: .omitted, time: .standard)).foregroundStyle(.secondary)
                    }
                    if let thread = row.thread, let url = thread.url {
                        Button { NSWorkspace.shared.open(url) } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "bubble.left")
                                Text(thread.title).lineLimit(1).truncationMode(.tail)
                                Image(systemName: "arrow.up.right").font(.caption2.weight(.semibold))
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(Color.accentColor)
                        .help("Открыть в T3 Code · " + thread.title)
                    }
                    AuditAddress(row: row, name: $names[row.address]).id(row.address)
                    HStack {
                        Text([row.routeTitle, row.device].filter { !$0.isEmpty }.joined(separator: " · "))
                            .foregroundStyle(row.alert ? Color.orange : row.ignoredBy != nil ? .secondary :
                                                row.vpnName == nil ? color(row.route) : .purple).lineLimit(1)
                        Spacer(minLength: 3)
                        volume(row.bytes)
                    }
                    if let explanation = row.explanation {
                        Text(explanation)
                            .font(.caption).foregroundStyle(row.alert ? Color.orange : .secondary)
                    }
                    HStack {
                        Text("\(row.active ? "Открыто" : "Было") · \(row.transport.uppercased()) · PID \(row.pid)")
                            .foregroundStyle(.secondary).lineLimit(1)
                        Spacer()
                        if row.reason != nil, let group = model.snapshot.enabled.first(where: { $0.id == row.group })?.group {
                            Button(row.ruleIndex != nil ? "Правило…" : row.destinationException == nil ? "Исключить…" : "Вернуть…") {
                                destination = (row, group, names[row.address])
                            }
                            .buttonStyle(.link)
                            .help("Настроить исключение в группе «\(row.group)»")
                        }
                    }
                    .font(.caption)
                }
                .help("\(row.address) · \(row.firstSeen.formatted()) — \(row.lastSeen.formatted())")
                Divider()
            }
        }
        .font(.subheadline)
        .padding(.trailing, 4)
    }

    var body: some View {
        if let destination {
            AuditException(row: destination.row, group: destination.group, suggested: destination.suggested,
                           save: { try model.saveChange($0, editing: destination.group) },
                           close: { self.destination = nil })
        } else if let editing {
            AuditRules(group: editing, model: model, save: { try model.saveChange($0, editing: editing) },
                       close: { self.editing = nil })
        } else {
            details
        }
    }

    private var details: some View {
        let value = report
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Button { model.showingAudit = false } label: {
                    Image(systemName: "chevron.left").frame(width: 20, height: 24).contentShape(Rectangle())
                }
                .accessibilityLabel("Назад")
                Text("Контроль обхода").font(.headline)
                Spacer()
                Button { model.refresh() } label: { Image(systemName: "arrow.clockwise") }.help("Обновить")
                Button { confirming = true } label: { Image(systemName: "trash") }.help("Очистить историю")
            }
            .buttonStyle(.plain)
            .confirmationDialog("Сбросить счётчики и историю контроля?", isPresented: $confirming) {
                Button("Сбросить", role: .destructive) { model.clearAudit() }
                Button("Отмена", role: .cancel) {}
            }
            SectionTabs(section: $section, labels: ["Маршруты", "Обходы · \(value.alerts)", "Все"])
            if let issue = value.issue {
                Text(issue).font(.subheadline).foregroundStyle(.orange)
            } else if let alert = value.latestAlert, section == 0 {
                Button { section = 1 } label: {
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(alert.group) · \(alert.routeTitle) · \(alert.target)").lineLimit(1).truncationMode(.middle)
                            if let reason = alert.explanation { Text(reason).font(.caption).lineLimit(2) }
                        }
                    } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                    .foregroundStyle(.orange)
                }
                .buttonStyle(.plain)
            }
            if section == 0 {
                ViewThatFits(in: .vertical) {
                    routes(value).fixedSize(horizontal: false, vertical: true)
                    ScrollView { routes(value) }
                }
                .frame(maxHeight: 282)
            } else {
                ScrollView { connections(value) }
                    .id(section)
                    .frame(height: 302)
            }
            VStack(alignment: .leading, spacing: 3) {
                if let date = value.sampledAt {
                    Text("Все порты · замер в \(date.formatted(date: .omitted, time: .standard))")
                } else { Text("Ждём первый замер") }
                Text(section == 0 ? "Открытые соединения и трафик с начала контроля." :
                        "Короткие соединения могут не попасть в замер.")
            }
            .font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct AuditAddress: View {
    let row: AuditFlow
    @Binding var name: String?
    @State private var lookingUp = false
    @State private var missing = false

    var body: some View {
        HStack {
            Text(row.target).monospaced().lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            if row.canResolve && name == nil {
                Spacer()
                Button(lookingUp ? "Поиск…" : "Имя по DNS") {
                    lookingUp = true
                    let address = row.address
                    Task {
                        let answer = await Task.detached { ReverseDNS.lookup(address) }.value
                        guard !Task.isCancelled else { return }
                        name = answer
                        missing = answer == nil
                        lookingUp = false
                    }
                }
                .disabled(lookingUp).font(.caption).buttonStyle(.link)
                .help("Запросить у DNS имя адреса. Оно может отличаться от домена запроса.")
            }
        }
        if row.canResolve, let name {
            Text("PTR · \(name)").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
        } else if missing { Text("Имя не найдено").font(.caption).foregroundStyle(.secondary) }
    }
}
