import SwiftUI

private let mint = Color(red: 0.26, green: 0.87, blue: 0.8)
private let iris = Color(red: 0.67, green: 0.61, blue: 1)
private let support = URL(string: "https://kkbar.kai-app.ru/support/")!
private let privacy = URL(string: "https://kkbar.kai-app.ru/privacy/")!

@main
struct StoreApp: App {
    @StateObject private var model = TrafficModel()

#if STORE_DIAGNOSTICS
    init() {
        if let action = CommandLine.arguments.dropFirst().first, action.hasPrefix("--diagnose-") {
            Task { await StoreDiagnostics.run(action) }
        }
    }
#endif

    var body: some Scene {
        Window("KKTun Bar", id: "panel") {
            Panel(model: model, filter: model.filter)
        }
        .windowResizability(.contentSize)
        .windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(replacing: .help) {
                Link("Поддержка KKTun Bar", destination: support)
                Link("Конфиденциальность", destination: privacy)
            }
        }
        MenuBarExtra {
            Compact(live: model.live, filter: model.filter)
        } label: {
            Indicator(filter: model.filter)
        }
        .menuBarExtraStyle(.window)
    }
}

struct Indicator: View {
    @ObservedObject var filter: FilterControl
    var body: some View {
        Label("KKTun Bar", systemImage: filter.status.state == .active ? "checkmark.shield" : "arrow.up.arrow.down.circle")
    }
}

struct Compact: View {
    @ObservedObject var live: LiveTraffic
    @ObservedObject var filter: FilterControl
    @Environment(\.openWindow) var open
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack { Text("KKTun Bar").font(.headline); Spacer(); Text(live.device.isEmpty ? "Сеть Mac" : live.device) }
            Graph(history: live.history).frame(height: 76)
            HStack {
                Text("↓ " + Rate.bytes(live.history.last?.down ?? 0) + "/с").foregroundStyle(mint)
                Spacer()
                Text("↑ " + Rate.bytes(live.history.last?.up ?? 0) + "/с").foregroundStyle(iris)
            }.monospacedDigit()
            Divider()
            Text(filter.status.message).fixedSize(horizontal: false, vertical: true)
            if let event = filter.status.events?.last {
                Text("Последний отказ · " + event.process + " · " + event.time.formatted(date: .omitted, time: .standard))
                    .foregroundStyle(.orange)
            }
            HStack {
                Button("Открыть панель") { open(id: "panel"); NSApp.activate(ignoringOtherApps: true) }
                    .buttonStyle(.borderedProminent)
                Spacer()
                Button("Выйти") { NSApp.terminate(nil) }
            }
        }.padding(16).frame(width: 328).background(Color(red: 0.085, green: 0.11, blue: 0.17)).preferredColorScheme(.dark)
            .onAppear {
                live.beginObserving()
                filter.beginUIObserving()
                filter.check(force: true)
            }
            .onDisappear {
                live.endObserving()
                filter.endUIObserving()
            }
    }
}

private struct TrafficOverview: View {
    @ObservedObject var live: LiveTraffic

    var body: some View {
        VStack(spacing: 18) {
            HStack(spacing: 18) {
                Picker("Интерфейс", selection: $live.device) {
                    Text("Сеть Mac").tag("")
                    ForEach(live.interfaces, id: \.self) { Text($0).tag($0) }
                }.labelsHidden().frame(width: 155).help("Сеть Mac суммирует интерфейсы en. Для отдельного туннеля выберите utun.")
                Spacer()
                Text("↓ " + Rate.bytes(live.history.last?.down ?? 0) + "/с").foregroundStyle(mint)
                Text("↑ " + Rate.bytes(live.history.last?.up ?? 0) + "/с").foregroundStyle(iris)
            }.font(.headline).monospacedDigit()
            Graph(history: live.history).frame(height: 102)
            HStack {
                Text("60 с назад")
                Spacer()
                Text("Весь трафик выбранной сети")
                Spacer()
                Text("Сейчас")
            }.font(.caption).foregroundStyle(.secondary)
        }.padding(18).background(.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 16))
    }
}

struct Graph: View {
    let history: [Rate]
    var body: some View {
        Canvas { context, size in
            let peak = max(1, history.map { max($0.up, $0.down) }.max() ?? 1)
            for i in 0...3 {
                let y = CGFloat(i) / 3 * size.height
                var grid = Path()
                grid.move(to: CGPoint(x: 0, y: y))
                grid.addLine(to: CGPoint(x: size.width, y: y))
                context.stroke(grid, with: .color(.white.opacity(0.13)), style: .init(lineWidth: 1, dash: [3, 5]))
            }
            for incoming in [true, false] {
                let color = incoming ? mint : iris
                var line = Path()
                let step = size.width / 59
                let start = CGFloat(60 - history.count) * step
                for (i, sample) in history.enumerated() {
                    let p = CGPoint(x: start + CGFloat(i) * step,
                                    y: size.height * (1 - 0.93 * (incoming ? sample.down : sample.up) / peak))
                    if i == 0 { line.move(to: p) } else { line.addLine(to: p) }
                }
                guard let tip = line.currentPoint else { continue }
                var area = line
                area.addLine(to: CGPoint(x: size.width, y: size.height))
                area.addLine(to: CGPoint(x: start, y: size.height))
                area.closeSubpath()
                context.fill(area, with: .linearGradient(.init(colors: [color.opacity(0.35), color.opacity(0.015)]),
                                                         startPoint: .zero, endPoint: CGPoint(x: 0, y: size.height)))
                context.stroke(line, with: .color(color), style: .init(lineWidth: 2, lineJoin: .round))
                context.fill(Path(ellipseIn: CGRect(x: tip.x - 3, y: tip.y - 3, width: 6, height: 6)), with: .color(color))
            }
        }.accessibilityLabel("Скорость сети за последнюю минуту")
    }
}

struct Panel: View {
    @ObservedObject var model: TrafficModel
    @ObservedObject var filter: FilterControl
    @State private var draft: WatchGroup?
    @State private var editing: String?
    @State private var tab = 0
    @State private var stop = false
    @State private var remove = false
    @State private var alert: String?
    @Environment(\.scenePhase) private var phase

    private var selectedRule: BlockRule? { filter.status.rules.first { $0.group == model.selected } }
    private var items: [FlowEntry] { filter.status.flows.filter { $0.group == model.selected } }
    private var denials: [BlockEvent] { (filter.status.events ?? []).filter { $0.group == model.selected } }

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 242)
            Divider()
            VStack(alignment: .leading, spacing: 18) {
                TrafficOverview(live: model.live)
                if let group = model.group {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(group.name).font(.title2.bold()).lineLimit(1)
                            Text(group.processes.joined(separator: " · ")).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                                .help(group.processes.joined(separator: ", "))
                        }
                        Spacer()
                        Button { editing = group.id; draft = group } label: { Label("Изменить", systemImage: "pencil") }
                            .disabled(selectedRule != nil || filter.busy)
                            .help("Для изменения списка процессов выключите правило группы")
                        Button { remove = true } label: { Image(systemName: "trash") }
                            .disabled(selectedRule != nil || filter.busy).help("Удалить группу")
                    }
                    SectionTabs(section: $tab, labels: ["Правило", "Соединения · \(items.count)", "Блокировки · \(denials.count)"])
                    if tab == 0 {
                        RuleForm(model: model, filter: filter, group: group, rule: selectedRule)
                            .id(group.name)
                    } else { records }
                } else {
                    ContentUnavailableView("Добавьте группу", systemImage: "plus.circle",
                                           description: Text("Укажите имя процесса, за которым хотите следить."))
                }
                Spacer(minLength: 0)
            }.padding(.horizontal, 28).padding(.top, 14).padding(.bottom, 20).frame(width: 698)
        }
        .frame(width: 941, height: 668)
        .background(Color(red: 0.10, green: 0.12, blue: 0.17))
        .preferredColorScheme(.dark)
        .onAppear {
            model.live.beginObserving()
            filter.beginUIObserving()
            filter.check(force: true)
        }
        .onDisappear {
            model.live.endObserving()
            filter.endUIObserving()
        }
        .onChange(of: filter.status.rules, initial: true) { model.syncRules() }
        .task(id: phase) {
            guard phase == .active else { return }
            filter.check(force: true)
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard !Task.isCancelled else { break }
                filter.check()
            }
        }
        .sheet(item: $draft) { item in EditGroup(model: model, item: item, original: editing) }
        .alert("Выключить фильтр для всех групп?", isPresented: $stop) {
            Button("Отмена", role: .cancel) {}
            Button("Остановить", role: .destructive) {
                Task {
                    do { try await filter.apply(nil, groups: model.groups) }
                    catch { alert = filter.error ?? error.localizedDescription }
                }
            }
        } message: { Text("Ограничения будут сняты, история фильтра очистится.") }
        .alert("Удалить группу «\(model.selected)»?", isPresented: $remove) {
            Button("Отмена", role: .cancel) {}
            Button("Удалить", role: .destructive) {
                let rest = model.groups.filter { $0.name != model.selected }
                do { try model.save(rest, selection: rest.first?.name ?? "") }
                catch { alert = String(describing: error) }
            }
        }
        .alert("Не удалось применить изменения", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
            Button("Закрыть") {}
        } message: { Text(alert ?? "") }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 9) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 42, height: 42)
                Text("KKTun Bar").font(.title2.bold())
            }
            HStack {
                Text("Группы").font(.headline).foregroundStyle(.secondary)
                Spacer()
                Button { editing = nil; draft = WatchGroup(name: "", processes: []) } label: {
                    Image(systemName: "plus.circle").font(.title3)
                }.buttonStyle(.plain).help("Добавить группу").disabled(filter.busy)
            }.padding(.top, 12)
            ScrollView {
                VStack(spacing: 4) {
                    ForEach(model.groups) { group in
                        let rule = filter.status.rules.first { $0.group == group.name }
                        let active = group.name == model.selected
                        Button { model.selected = group.name } label: {
                            HStack(spacing: 10) {
                                Image(systemName: rule == nil ? "circle.dashed" : rule?.mode == .monitor ? "waveform.path.ecg" : "shield.fill")
                                    .foregroundStyle(rule == nil ? Color.secondary : mint).frame(width: 20)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(group.name).font(.headline).lineLimit(1)
                                    Text(rule?.mode.title ?? "Выключено").font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                            }.padding(10).background(active ? iris.opacity(0.19) : .clear, in: RoundedRectangle(cornerRadius: 10))
                                .contentShape(Rectangle())
                        }.buttonStyle(.plain).disabled(filter.busy)
                    }
                }
            }
            Divider()
            HStack {
                Circle().fill(filter.status.state == .active ? mint : filter.status.state == .unconfirmed ? Color.orange : Color.secondary)
                    .frame(width: 8, height: 8)
                Text(filter.status.state == .off ? "Фильтр выключен" : filter.status.message)
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if !filter.status.rules.isEmpty {
                Button("Остановить фильтр") { stop = true }.disabled(filter.busy)
            }
            if let n = filter.status.unidentified, n > 0 {
                Text("Пропущено без определения процесса · \(n)").font(.caption).foregroundStyle(.orange)
            }
            Link("Поддержка", destination: support)
            Link("Конфиденциальность", destination: privacy)
        }
        .padding(.horizontal, 17).padding(.top, 17).padding(.bottom, 24)
        .frame(maxHeight: .infinity).background(.black.opacity(0.22))
    }

    @ViewBuilder private var records: some View {
        if tab == 1 && !items.isEmpty {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    ForEach(items.reversed()) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(item.process + " · " + (item.port.map(String.init) ?? "—")).bold()
                                Text(item.route.rawValue).foregroundStyle(item.route == .bridge ? mint : iris)
                            }
                            Spacer()
                            Text("↓ " + Rate.bytes(Double(item.inbound)) + "   ↑ " + Rate.bytes(Double(item.outbound)))
                            Text(item.started.formatted(date: .omitted, time: .standard)).foregroundStyle(.secondary).frame(width: 76)
                        }.monospacedDigit()
                        Divider()
                    }
                }
            }
            Text("До 128 последних соединений всех групп с момента изменения правил. Объём по отчётам macOS обновляется с задержкой.").font(.caption).foregroundStyle(.secondary)
        } else if tab == 2 && !denials.isEmpty {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    ForEach(denials.reversed()) { event in
                        HStack {
                            Text(event.process).bold()
                            Text(event.summary).foregroundStyle(.secondary)
                            Spacer()
                            Text(event.time.formatted(date: .omitted, time: .standard)).monospacedDigit()
                        }
                        Text(event.reason?.title ?? "Отклонено правилом").foregroundStyle(.orange)
                        Divider()
                    }
                }
            }
            Text("До 64 последних блокировок всех групп с момента запуска фильтра.").font(.caption).foregroundStyle(.secondary)
        } else {
            ContentUnavailableView(tab == 1 ? "Нет записей о соединениях" : "Нет записей о блокировках",
                systemImage: tab == 1 ? "waveform.path.ecg" : "checkmark.shield",
                description: Text(selectedRule == nil ? "Выберите режим на вкладке «Правило»." : "Здесь появятся новые события выбранной группы."))
        }
    }
}
