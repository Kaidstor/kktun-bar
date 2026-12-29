import SwiftUI
import ServiceManagement

@MainActor
final class Monitor: ObservableObject {
    var snapshot = Snapshot() {
        willSet { if panelVisible || settingsVisible { objectWillChange.send() } }
    }
    @Published private(set) var check: ExitCheck?
    @Published private(set) var showingExits = false
    @Published var login = SMAppService.mainApp.status
    @Published var notice: String?
    @Published private(set) var configError: String?
    var onChange: (() -> Void)?
    var openAudit: (() -> Void)?
    var openSettings: (() -> Void)?
    var settingsVisible = false
    @Published var showingAudit = false
    @Published var showingProtection = false
    var initialBlockHistory = false
    let filter = FilterControl()
    private var auditRevision = 0
    private let auditDNS = AuditDNS()
    private let sampler = Sampler()
    private var exitTask: Task<Void, Never>?
    private var store: WatchStore
    private var reading: Task<Void, Never>?
    private var panelVisible = false
    private var stream: NettopStream?
    private var streamStart: Task<Void, Never>?
    private var lastFrame = Date.distantPast
    private var retryAfter = Date.distantPast
    private var pollingPartial = false
    private var needsFullPoll = false
    var bridgeIssue: String? { snapshot.bridgeIssue(exitFailed: check?.failed == true) }

    init(store: WatchStore = WatchStore()) {
        self.store = store
    }

    @discardableResult
    private func reload() -> Bool {
        do {
            try store.reload()
            if configError != nil { configError = nil; onChange?() }
            guard store.current.groups != snapshot.providers.map(\.group) ||
                    store.current.auditEnabled != snapshot.audit.enabled else { return false }
            if !store.current.auditEnabled && showingAudit { showingAudit = false }
            snapshot.configure(store.current)
            onChange?()
            return true
        } catch {
            let message = (error as? BarError)?.description ?? "Не удалось прочитать config.json"
            if configError != message { configError = message; onChange?() }
            return false
        }
    }

    func handle(_ command: BarCommand) async throws -> ControlReply {
        if reload() { schedule(hidden: false) }
        var history = false
        switch command {
        case .protection(let action):
            switch action {
            case .status, .history:
                let history: Bool
                if case .history = action { history = true } else { history = false }
                return ControlReply(configError: configError, protection: await filter.read(history: history))
            case .disable:
                try await filter.apply(nil, groups: store.current.groups)
            case .set(let change):
                try await setProtection(change)
            }
            return ControlReply(protection: filter.status.report())
        case .audit(let action):
            switch action {
            case .enable, .disable:
                try setAudit(action == .enable)
                await reading?.value
            case .clear:
                clearAudit()
                await reading?.value
            case .show:
                guard snapshot.audit.enabled else { throw BarError("Сначала включите контроль через audit enable") }
                showingProtection = false
                showingAudit = true
                openAudit?()
            case .history, .status: break
            }
            return ControlReply(configError: configError,
                                networkSource: snapshot.date == nil ? nil : snapshot.source.rawValue,
                                audit: snapshot.audit.report(history: action == .history, problem: snapshot.problem))
        case .list: return ControlReply(configError: configError, groups: store.current.groups)
        case .change(let change):
            try saveChange(change)
            return ControlReply(groups: store.current.groups)
        case .refresh:
            schedule(hidden: false)
            await reading?.value
            if let problem = snapshot.problem { throw BarError(problem) }
        case .history: history = true
        case .status, .stats: break
        }
        var reply = ControlReply.report(snapshot, issue: bridgeIssue, history: history)
        reply.configError = configError
        reply.protection = filter.status.report(history: history)
        return reply
    }

    func setProtection(_ change: BlockChange, original: WatchGroup? = nil) async throws {
        if reload() { schedule(hidden: false) }
        if change.mode != .off {
            if let configError { throw BarError(configError) }
            if let original, !store.current.groups.contains(original) {
                throw BarError("Настройки группы изменились. Откройте блокировку заново.")
            }
        }
        try await filter.apply(change, groups: store.current.groups)
    }

    func saveChange(_ change: WatchChange, editing original: WatchGroup? = nil) throws {
        if let original {
            if reload() { schedule(hidden: false) }
            guard store.current.groups.contains(original) else {
                throw BarError("Настройки группы изменились. Откройте правила заново.")
            }
        }
        if let configError { throw BarError(configError) }
        try filter.checkWatch(change)
        let next = try store.current.changing(change)
        guard next != store.current else { return }
        try store.save(next)
        snapshot.configure(next, change: change)
        onChange?()
        schedule(hidden: false)
    }

    func setAudit(_ enabled: Bool) throws {
        if reload() { schedule(hidden: false) }
        if let configError { throw BarError(configError) }
        guard store.current.auditEnabled != enabled else { return }
        var config = store.current
        config.audit = enabled ? true : nil
        try store.save(config)
        auditRevision += 1
        snapshot.configure(config)
        if !enabled { showingAudit = false }
        onChange?()
        schedule(hidden: false)
    }

    var auditBinding: Binding<Bool> {
        Binding(get: { self.snapshot.audit.enabled }, set: { enabled in
            do { try self.setAudit(enabled); self.notice = nil }
            catch { self.notice = (error as? BarError)?.description ?? "Не удалось изменить режим" }
        })
    }

    func registerThread(_ registration: T3Registration) {
        guard snapshot.auditing else { return }
        Task { await sampler.registerThread(registration) }
    }

    func clearAudit() {
        guard snapshot.audit.enabled else { return }
        auditRevision += 1
        snapshot.audit.clear()
        onChange?()
        schedule(hidden: false)
    }

    func refresh(hidden: Bool = false) {
        let changed = reload()
        schedule(hidden: hidden && !changed)
    }

    func setPanelVisible(_ visible: Bool) {
        panelVisible = visible
        if visible {
            filter.check(force: true)
            objectWillChange.send()
            // A hover immediately before a click already requested a full sample.
            if !reload(), snapshot.canStream, let date = snapshot.date,
               (0..<(snapshot.auditing ? 3 : 0.5)).contains(Date().timeIntervalSince(date)), reading == nil {
                prepareStream()
            } else {
                schedule(hidden: false)
            }
        } else if !snapshot.auditing {
            stopStream()
        }
    }

    func periodicRefresh() {
        guard panelVisible || snapshot.auditing else { return }
        if reload() || (stream == nil && streamStart == nil) {
            schedule(hidden: false)
        } else if stream != nil && !(0...3).contains(Date().timeIntervalSince(lastFrame)) {
            stopStream(failed: true)
            schedule(hidden: false)
        }
    }

    func stopStream(failed: Bool = false) {
        streamStart?.cancel()
        streamStart = nil
        stream?.stop()
        stream = nil
        if failed { retryAfter = Date().addingTimeInterval(15) }
    }

    private func prepareStream() {
        guard snapshot.source == .nettop, panelVisible || snapshot.auditing, snapshot.canStream,
              stream == nil, streamStart == nil, Date() >= retryAfter else { return }
        streamStart = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard !Task.isCancelled, let self else { return }
            self.streamStart = nil
            self.startStream()
        }
    }

    private func startStream() {
        let names = Sampler.processes(snapshot, http: snapshot.httpPID, socks: snapshot.socksPID)
        lastFrame = Date()
        do {
            stream = try NettopStream(processes: names) { [weak self] sender, frame in
                guard let self, self.stream === sender else { return }
                guard let frame else {
                    self.stopStream(failed: true)
                    self.schedule(hidden: false)
                    return
                }
                self.lastFrame = Date()
                if self.reading == nil { self.schedule(hidden: false, frame: frame) }
            }
        } catch { stopStream(failed: true) }
    }

    func refreshDomains() {
        let names = snapshot.auditing ? Set(snapshot.enabled.flatMap { $0.group.ignoreDomains ?? [] }) : []
        auditDNS.refresh(names) { [weak self] answers in
            guard let self, self.snapshot.audit.enabled, answers != self.snapshot.audit.dns else { return }
            let groups = self.snapshot.providers.map(\.group)
            self.snapshot.audit.updateDNS(answers, groups: groups)
            self.onChange?()
        }
    }

    private func schedule(hidden: Bool, frame: NettopFrame? = nil) {
        refreshDomains()
        if !hidden && frame == nil { stopStream() }
        if reading != nil {
            if !hidden && pollingPartial { needsFullPoll = true }
            return
        }
        var pollingHidden = hidden && (check?.current(for: snapshot) ?? true)
        var pending = frame
        let sender = stream
        pollingPartial = pollingHidden || frame != nil
        reading = Task {
            defer { reading = nil; prepareStream() }
            repeat {
                if needsFullPoll {
                    pollingHidden = false
                    pending = nil
                    pollingPartial = false
                    needsFullPoll = false
                }
                let before = snapshot
                let revision = auditRevision
                do {
                    let sample = try await sampler.poll(before, hidden: pollingHidden, frame: pending,
                                                        continuous: panelVisible || before.auditing)
                    if pending != nil && sender !== stream { continue }
                    // A watch edit can arrive while nettop is running with the old process list.
                    guard before.providers.map(\.group) == snapshot.providers.map(\.group),
                          before.audit.enabled == snapshot.audit.enabled, auditRevision == revision else {
                        needsFullPoll = true
                        continue
                    }
                    guard let sample else { continue }
                    if sample.network.source == .nstat && stream != nil { stopStream() }
                    snapshot.update(sample)
                    if let check, !check.current(for: snapshot) {
                        hideExits()
                        self.check = nil
                    }
                } catch {
                    if pending != nil {
                        if sender === stream {
                            stopStream(failed: !(error is Sampler.SourceChanged))
                            needsFullPoll = true
                        }
                        continue
                    }
                    snapshot.problem = "Не удалось получить данные о сети"
                    hideExits()
                    check = nil
                }
                onChange?()
            } while needsFullPoll
        }
    }

    func toggleExits() {
        if showingExits { hideExits(); return }
        guard snapshot.date != nil else { return }
        let baseline = snapshot
        check = nil
        showingExits = true
        exitTask = Task {
            guard !Task.isCancelled else { return }
            let result = await ExitCheck.perform(baseline)
            guard !Task.isCancelled else { return }
            showExits(result)
            refresh()
        }
    }

    func showExits(_ result: ExitCheck) {
        guard result.current(for: snapshot) else { hideExits(); return }
        check = result
        showingExits = true
        exitTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(30), tolerance: .zero)
            guard !Task.isCancelled else { return }
            self?.hideExits()
        }
    }

    func hideExits() {
        guard showingExits else { return }
        exitTask?.cancel()
        exitTask = nil
        showingExits = false
        if check?.failed != true { check = nil }
    }

    func changeLogin() {
        notice = nil
        do {
            switch SMAppService.mainApp.status {
            case .enabled: try SMAppService.mainApp.unregister()
            case .requiresApproval: SMAppService.openSystemSettingsLoginItems()
            default: try SMAppService.mainApp.register()
            }
        } catch { notice = "Не удалось изменить запуск при входе" }
        login = SMAppService.mainApp.status
    }
}

struct TrafficSparkline: View {
    let history: [Bytes]
    var body: some View {
        let peak = max(1024, history.map { max($0.down, $0.up) }.max() ?? 0)
        Canvas { context, size in
            let baseline = size.height - 2
            context.fill(Path(CGRect(x: 0, y: baseline, width: size.width, height: 0.6)), with: .color(.secondary.opacity(0.23)))
            let step = (size.width - 4) / CGFloat(Meter.historyLimit - 1)
            let start = 2 + step * CGFloat(Meter.historyLimit - history.count)
            for down in [false, true] {
                guard history.contains(where: { (down ? $0.down : $0.up) > 0 }) else { continue }
                let color = down ? Color.teal : Color.indigo
                var line = Path()
                for (i, sample) in history.enumerated() {
                    let x = start + step * CGFloat(i)
                    let y = baseline - CGFloat(down ? sample.down : sample.up) / CGFloat(peak) * (size.height - 4)
                    let p = CGPoint(x: x, y: y)
                    if i == 0 { line.move(to: p) } else { line.addLine(to: p) }
                }
                guard let end = line.currentPoint else { continue }
                var area = line
                area.addLine(to: CGPoint(x: end.x, y: baseline))
                area.addLine(to: CGPoint(x: start, y: baseline))
                area.closeSubpath()
                context.fill(area, with: .linearGradient(Gradient(colors: [color.opacity(0.18), color.opacity(0.02)]),
                                                         startPoint: .zero, endPoint: CGPoint(x: 0, y: baseline)))
                context.stroke(line, with: .color(color), style: .init(lineWidth: 1.25, lineCap: .round, lineJoin: .round))
                context.fill(Path(ellipseIn: CGRect(x: end.x - 1.5, y: end.y - 1.5, width: 3, height: 3)), with: .color(color))
            }
        }
        .frame(width: 122, height: 28)
        .help("Верхняя граница графика · \(Bytes.format(peak))/с")
        .accessibilityHidden(true)
    }
}

struct Rates: View {
    let rate: Bytes

    var body: some View {
        HStack(spacing: 10) {
            ForEach([true, false], id: \.self) { down in
                HStack(spacing: 3) {
                    Image(systemName: down ? "arrow.down" : "arrow.up")
                        .foregroundStyle(down ? Color.teal : Color.indigo)
                    Text(Bytes.format(down ? rate.down : rate.up) + "/с")
                        .monospacedDigit()
                }
            }
        }
        .lineLimit(1).minimumScaleFactor(0.8)
    }
}

extension WatchGroup {
    var icon: String {
        switch name {
        case "Gemini": "sparkles"
        case "Codex": "terminal"
        default: "macwindow"
        }
    }
}

private struct AppRow: View {
    let provider: Provider
    let state: Snapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: provider.group.icon)
                    .font(.title3)
                    .frame(width: 18, height: 17)
                    .accessibilityHidden(true)
                Text(provider.group.label).font(.headline).lineLimit(1).help(provider.group.label)
                Spacer()
                if provider.running {
                    if provider.routes == [.vpn] {
                        Text(state.vpn.device).monospaced().foregroundStyle(.secondary)
                        Text("·").foregroundStyle(.tertiary)
                    }
                    Text("\(provider.count) соед.").foregroundStyle(.secondary).fixedSize()
                }
            }
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    let description = provider.describe(state)
                    let viaBridge = provider.routes == [.http] || provider.routes == [.socks]
                    Text(viaBridge ? "Через мост KKTun" : description)
                        .lineLimit(2).fixedSize(horizontal: false, vertical: true)
                        .help(description).foregroundStyle(.secondary)
                    if provider.running { Rates(rate: provider.meter.rate) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if provider.running {
                    TrafficSparkline(history: provider.meter.history)
                }
            }
            if let warning = provider.warning(state) {
                Label(warning, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.medium)).foregroundStyle(.orange)
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true).help(warning)
            }
        }
        .font(.subheadline)
    }
}

struct Dashboard: View {
    @ObservedObject var model: Monitor
    @AppStorage("showRate") private var showRate = false
    @AppStorage("showInactiveGroups") private var showInactive = false
    private var s: Snapshot { model.snapshot }
    private var title: String {
        if s.problem != nil { return "Нет данных" }
        if s.date == nil { return "Проверка" }
        if !s.ready { return "Сбой" }
        if model.check?.failed == true { return "Нет ответа" }
        if s.bridge.rate.moving { return "Идёт трафик" }
        return s.active ? "Новый CONNECT" : "Запущен"
    }

    private func toolbarIcon(_ symbol: String) -> some View {
        Image(systemName: symbol)
            .resizable().scaledToFit()
            .frame(width: 16, height: 16)
            .frame(width: 24, height: 24)
            .contentShape(Rectangle())
    }

    @ViewBuilder private var optionsContent: some View {
        Button("Настройки…") { model.openSettings?() }
            .keyboardShortcut(",", modifiers: .command)
        Divider()
        Toggle("Контроль обхода прокси", isOn: model.auditBinding)
        Toggle("Скорость моста в строке меню", isOn: $showRate)
        Button {
            model.changeLogin()
        } label: {
            Label(model.login == .requiresApproval ? "Разрешить в настройках macOS…" : "Запускать при входе",
                  systemImage: model.login == .enabled ? "checkmark" : "power")
        }
        Divider()
        Button("Обновить сейчас") { model.refresh() }
        Button("Выйти из KKTun Bar") { NSApplication.shared.terminate(nil) }
    }

    private var options: some View {
        Group {
            // SwiftUI Menu can consume the first click just to activate an accessory app.
            if #available(macOS 14.4, *) {
                Button {
                    let menu = NSHostingMenu(rootView: optionsContent)
                    var location = NSEvent.mouseLocation
                    location.y -= 16
                    menu.popUp(positioning: nil, at: location, in: nil)
                } label: { toolbarIcon("ellipsis.circle") }
            } else {
                Menu { optionsContent } label: { toolbarIcon("ellipsis.circle") }
                    .menuStyle(.button).menuIndicator(.hidden)
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Другие действия")
        .help("Другие действия")
    }

    private var exitButton: some View {
        let label = model.showingExits ? "Скрыть выходы" : "Проверить выходы"
        return Button(action: model.toggleExits) {
            toolbarIcon("network")
                .foregroundStyle(model.showingExits ? Color.accentColor : Color.primary)
        }
        .buttonStyle(.plain)
        .disabled(s.date == nil || s.problem != nil)
        .accessibilityLabel(label)
        .help(model.showingExits ? label : "Проверить выходы моста и macOS через Cloudflare")
    }

    private var exits: some View {
        Group {
            if let result = model.check {
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
                    GridRow {
                        Text("Мост").foregroundStyle(.secondary)
                        Text(result.bridge ?? (result.bridgeTested ? "Нет ответа" : "Проверка пропущена"))
                    }
                    GridRow {
                        Text("macOS").foregroundStyle(.secondary)
                        Text(result.system ?? "Нет ответа")
                    }
                }
                .textSelection(.enabled)
                .monospacedDigit()
                .help("Проверено в " + result.time.formatted(date: .omitted, time: .standard))
            } else {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Проверяем выходы…")
                }
            }
        }
        .font(.callout)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var header: some View {
        HStack(spacing: 8) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable().interpolation(.high)
                .frame(width: 38, height: 38)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text("Мост KKTun").font(.headline)
                HStack(spacing: 6) {
                    Circle()
                        .fill(model.bridgeIssue != nil ? Color.orange : s.ready ? Color.green : Color.secondary)
                        .frame(width: 7, height: 7)
                    Text(title).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Spacer()
            exitButton
            Button { model.openSettings?() } label: { toolbarIcon("gearshape") }
                .buttonStyle(.plain)
                .accessibilityLabel("Настройки")
                .help("Настройки (⌘,)")
            options
        }
    }

    private var trafficHelp: String {
        var lines = ["Открытых соединений через мост: \(s.clients)"]
        if let date = s.lastConnect {
            let time = date.formatted(date: Calendar.current.isDateInToday(date) ? .omitted : .numeric, time: .standard)
            lines.append("Последний CONNECT через HTTP-мост · \(time)")
        }
        lines.append(s.counters.map { "С запуска KKTun принято подключений: \($0.socks.accepted). Байты после согласования SOCKS, включая TLS." }
                     ?? "Выборка сокетов SOCKS. Короткие соединения могут не попасть в замер.")
        return lines.joined(separator: "\n")
    }

    private var bridge: some View {
        let issue = model.bridgeIssue
        return VStack(alignment: .leading, spacing: 9) {
            header
            if model.showingExits {
                Divider()
                exits
            }
            if let issue {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        .accessibilityHidden(true)
                    Text(issue).fixedSize(horizontal: false, vertical: true).lineSpacing(3)
                }
                .font(.callout.weight(.medium))
            }
            if s.problem == nil && s.date != nil {
                Divider()
                if !s.endpoint.isEmpty {
                    Text(s.host.isEmpty ? "Сервер KKTun" : s.host)
                        .font(.callout).foregroundStyle(.secondary).lineLimit(1)
                        .help([s.endpoint, s.device].filter { !$0.isEmpty }.joined(separator: " · "))
                } else if issue == nil {
                    Text("Ожидание подключения к выходу")
                        .font(.callout).foregroundStyle(.secondary)
                }
                HStack(spacing: 4) {
                    Text(s.counters == nil ? "SOCKS · выборка" : "KKTun · с запуска")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("↓ " + Bytes.format(s.bridge.total.down) + "   ↑ " + Bytes.format(s.bridge.total.up))
                        .monospacedDigit()
                }
                .font(.subheadline)
                .help(trafficHelp)
                HStack(spacing: 4) {
                    Text(s.counters?.quic == nil ? "Сеть · с запуска Bar" : "QUIC · с подключения")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("↓ " + Bytes.format(s.wire.total.down) + "   ↑ " + Bytes.format(s.wire.total.up))
                        .monospacedDigit()
                }
                .font(.subheadline)
                .help(s.counters?.quic == nil ? "С начала наблюдения, включая служебные пакеты." :
                        "Обмен с сервером за текущее подключение QUIC, включая служебные пакеты. Не складывается с KKTun.")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func applications(_ groups: [Provider]) -> some View {
        VStack(alignment: .leading, spacing: 11) {
            ForEach(groups) { provider in
                Divider()
                AppRow(provider: provider, state: s)
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            if model.showingProtection {
                ProtectionView(model: model) { model.showingProtection = false }
            } else if model.showingAudit && s.audit.enabled {
                AuditDetails(model: model)
            } else {
                bridge
                let groups = s.panelGroups(showInactive: showInactive)
                if s.problem == nil && s.date != nil && !groups.isEmpty {
                    ViewThatFits(in: .vertical) {
                        applications(groups).fixedSize(horizontal: false, vertical: true)
                        ScrollView { applications(groups) }
                    }
                    .frame(maxHeight: 355)
                }
                if s.audit.enabled {
                    Divider()
                    AuditButton(report: s.auditStatus) { model.showingAudit = true }
                }
                Divider()
                ProtectionButton(filter: model.filter) { model.showingProtection = true }
            }
            if let error = model.configError { Text(error).font(.caption).foregroundStyle(.orange) }
            if let notice = model.notice { Text(notice).font(.caption).foregroundStyle(.orange) }
        }
        .padding(.horizontal, 16).padding(.vertical, 13)
        .frame(width: 365).fixedSize(horizontal: false, vertical: true)
    }
}
