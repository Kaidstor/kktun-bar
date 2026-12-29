import SwiftUI
import ServiceManagement

struct BarSettings: View {
    private static let sidebarWidth: CGFloat = 230
    @ObservedObject var model: Monitor
    @ObservedObject var filter: FilterControl
    @AppStorage("showRate") private var showRate = false
    @AppStorage("showInactiveGroups") private var showInactive = false
    @State private var navigation = SettingsNavigation()
    @State private var query = ""
    @State private var showingGroupInfo = false
    @FocusState private var searching: Bool
    @State private var sheet: Sheet?
    @State private var deleting: WatchGroup?
    @State private var error: String?

    private enum Sheet: Identifiable {
        case editor(WatchGroup?), audit(WatchGroup), protection(String?)
        var id: String {
            switch self {
            case .editor: "editor"
            case .audit: "audit"
            case .protection: "protection"
            }
        }
    }

    private var groups: [Provider] { model.snapshot.providers }
    private var current: Provider? { groups.first { $0.id == navigation.selected } }

    static func window(model: Monitor) -> NSWindow {
        let controller = NSHostingController(rootView: Self(model: model, filter: model.filter))
        controller.sizingOptions = []
        let window = NSWindow(contentViewController: controller)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        window.title = "Настройки KKTun Bar"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.titlebarSeparatorStyle = .none
        window.toolbarStyle = .unified
        window.isOpaque = false
        window.backgroundColor = .clear
        window.isReleasedWhenClosed = false
        window.contentMinSize = NSSize(width: 720, height: 456)
        window.setContentSize(NSSize(width: 800, height: 568))
        window.center()
        window.setFrameAutosaveName("BarSettingsUnified")
        return window
    }

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: Self.sidebarWidth).background(SettingsBackground(sidebar: true))
            Divider().background(SettingsBackground())
            SettingsDetail {
                VStack(alignment: .leading, spacing: 18) {
                    if let current { groupSettings(current) }
                    else { general }
                    if let notice = error ?? model.configError ?? model.notice {
                        Text(notice).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .buttonStyle(SettingsButtonStyle())
                .toggleStyle(.switch)
                .controlSize(.small)
                .padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 20)
                .frame(maxWidth: 820)
                .frame(maxWidth: .infinity)
            }
            .id(navigation.selected)
            .background(SettingsBackground())
        }
        .font(.system(size: 14, weight: .medium))
        .ignoresSafeArea()
        .toolbar {
            if #available(macOS 26, *) {
                ToolbarItem(placement: .navigation) { navigationBar }.sharedBackgroundVisibility(.hidden)
                if let current {
                    ToolbarSpacer(.flexible, placement: .primaryAction)
                    ToolbarItem(placement: .primaryAction) { groupActions(current) }.sharedBackgroundVisibility(.hidden)
                }
            } else {
                ToolbarItem(placement: .navigation) { navigationBar }
                if let current {
                    ToolbarItem(placement: .primaryAction) { Spacer() }
                    ToolbarItem(placement: .primaryAction) { groupActions(current) }
                }
            }
        }
        .onChange(of: navigation.selected) {
            showingGroupInfo = false
            error = nil
            query = ""
            searching = false
        }
        .onChange(of: groups.map(\.id)) { _, names in navigation.reconcile(names) }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            if model.settingsVisible { model.login = SMAppService.mainApp.status }
        }
        .sheet(item: $sheet) { item in
            Group {
                switch item {
                case .editor(let group):
                    GroupEditor(model: model, original: group) { name in select(name); sheet = nil }
                case .audit(let group):
                    AuditRules(group: group, model: model,
                               save: { try model.saveChange($0, editing: group) }, close: { sheet = nil })
                        .frame(width: 410).padding(22)
                case .protection(let name):
                    ProtectionView(model: model, group: name) { sheet = nil }
                        .frame(width: 410).padding(22)
                }
            }
            .font(.body)
            .presentationBackground { SettingsBackground() }
        }
        .alert("Удалить группу «\(deleting?.name ?? "")»?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }
        ), presenting: deleting) { group in
            Button("Отмена", role: .cancel) {}
            Button("Удалить", role: .destructive) { change(.remove, group) }
        } message: { _ in Text("Настройки группы и её история в панели будут удалены.") }
    }

    private var results: [Provider] {
        groups.filter { SettingsNavigation.matches($0.group, query: query) }
    }
    private var showsGeneral: Bool { SettingsNavigation.matches(nil, query: query) }

    private func select(_ name: String) {
        searching = false
        query = ""
        navigation.select(name)
    }

    private var search: some View {
        HStack(spacing: 8) {
            Button { searching = true } label: { Image(systemName: "magnifyingglass") }
                .keyboardShortcut("f", modifiers: .command)
                .accessibilityLabel("Поиск настроек").help("Поиск настроек (⌘F)")
                .foregroundStyle(.secondary)
            TextField("Поиск настроек", text: $query)
                .textFieldStyle(.plain)
                .focused($searching)
                .onSubmit {
                    if showsGeneral { select("") }
                    else if let first = results.first { select(first.id) }
                }
                .onExitCommand { query = ""; searching = false }
            if !query.isEmpty {
                Button { query = ""; searching = true } label: { Image(systemName: "xmark.circle.fill") }
                    .foregroundStyle(.secondary).accessibilityLabel("Очистить поиск")
            }
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 10).frame(height: 32)
        .settingsCapsule()
    }

    private var sidebarItems: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 9) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 42, height: 42)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text("KKTun Bar")
                    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
                    Text("Версия " + version).font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
            }.padding(.horizontal, 3).blurUnderHeader().padding(.bottom, 16)
            if showsGeneral {
                Button { select("") } label: {
                    HStack(spacing: 8) {
                        SettingsIcon("gearshape.fill", .gray)
                        Text("Общие")
                    }
                }.buttonStyle(SettingsLinkStyle(selected: navigation.selected.isEmpty)).blurUnderHeader().id("")
            }
            if !results.isEmpty {
                Text("Группы").font(.system(size: 12, weight: .semibold)).foregroundStyle(.secondary)
                    .blurUnderHeader().padding(.horizontal, 8).padding(.top, showsGeneral ? 17 : 0).padding(.bottom, 4)
                ForEach(results) { provider in
                    Button { select(provider.id) } label: {
                        HStack(spacing: 8) {
                            SettingsIcon(group: provider.group)
                            Text(provider.id).lineLimit(1).help(provider.id)
                            Spacer(minLength: 0)
                            if let rule = filter.status.rules.first(where: { $0.group == provider.id }) {
                                Image(systemName: "lock.fill").help(rule.mode.title)
                            }
                            Circle().fill(statusColor(provider)).frame(width: 7, height: 7)
                                .help(status(provider)).accessibilityLabel(status(provider))
                        }
                    }.buttonStyle(SettingsLinkStyle(selected: navigation.selected == provider.id))
                    .blurUnderHeader().id(provider.id)
                }
            } else if !showsGeneral {
                Text("Ничего не найдено").foregroundStyle(.secondary).padding(8)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 16).padding(.bottom, 4)
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            ScrollViewReader { reader in
                ScrollView { sidebarItems.id(VerticalEdge.top) }
                    .scrollIndicators(.hidden)
                    .scrollBounceBehavior(.always, axes: .vertical)
                    .safeAreaPadding(.bottom, 12)
                    .sidebarHeader(height: 96) { search }
                    .onChange(of: query) {
                        if query.isEmpty { reader.scrollTo(navigation.selected) }
                        else { reader.scrollTo(VerticalEdge.top, anchor: .top) }
                    }
                    .onChange(of: navigation.selected) { reader.scrollTo(navigation.selected) }
            }
            Divider()
            Button { sheet = .editor(nil) } label: {
                Label("Добавить группу", systemImage: "plus.circle")
            }
            .buttonStyle(SettingsLinkStyle()).padding(.vertical, 9)
            .disabled(groups.count >= 16 || filter.busy)
        }
        .padding(.horizontal, 10)
    }

    private var navigationBar: some View {
        HStack(spacing: 0) {
            Button { navigation.moveBack() } label: {
                Image(systemName: "chevron.left").frame(width: 32, height: 36).contentShape(Rectangle())
            }
            .disabled(navigation.back.isEmpty)
            .keyboardShortcut("[", modifiers: .command)
            .accessibilityLabel("Назад").help("Назад (⌘[)")
            Divider().frame(height: 20)
            Button { navigation.moveForward() } label: {
                Image(systemName: "chevron.right").frame(width: 32, height: 36).contentShape(Rectangle())
            }
            .disabled(navigation.forward.isEmpty)
            .keyboardShortcut("]", modifiers: .command)
            .accessibilityLabel("Вперёд").help("Вперёд (⌘])")
        }
        .buttonStyle(.plain)
        .settingsCapsule()
        .padding(.leading, Self.sidebarWidth - 83)
    }

    private func groupActions(_ provider: Provider) -> some View {
        let group = provider.group
        let protected = filter.status.rules.contains { $0.group == group.name }
        return HStack(spacing: 8) {
            Button { showingGroupInfo.toggle() } label: {
                Image(systemName: "info.circle")
                    .font(.system(size: 14, weight: .semibold))
                    .frame(width: 20, height: 24).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("О слежении за группой")
            .accessibilityLabel("О слежении за группой")
            .popover(isPresented: $showingGroupInfo, arrowEdge: .top) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Слежение за группой «\(group.name)»").font(.headline)
                    Text("Переключатель включает учёт трафика для выбранных процессов и портов. Блокировка настраивается отдельно.")
                    if protected {
                        Text("Чтобы остановить слежение, сначала выключите блокировку для этой группы.")
                            .foregroundStyle(.secondary)
                    }
                }
                .font(.body).fixedSize(horizontal: false, vertical: true)
                .frame(width: 260, alignment: .leading).padding(16)
            }
            Toggle("Слежение за группой \(group.name)", isOn: Binding(
                get: { group.enabled }, set: { change($0 ? .enable : .disable, group) }
            ))
            .toggleStyle(.switch).labelsHidden().controlSize(.mini).fixedSize()
            .disabled(filter.busy || protected)
            .help(protected ? "Сначала выключите блокировку" : group.enabled ? "Отключить слежение" : "Включить слежение")
        }.padding(.trailing, 11)
    }

    private func statusColor(_ provider: Provider) -> Color {
        switch provider.observation(model.snapshot) {
        case .mismatch: .orange
        case .match, .observed, .unknown, .noConnections: .green
        default: .secondary.opacity(0.6)
        }
    }

    private func status(_ provider: Provider) -> String {
        if provider.observation(model.snapshot) == .notObserved { return "Нет запущенных процессов" }
        return provider.describe(model.snapshot)
    }

    private var general: some View {
        let snapshot = model.snapshot
        return Group {
            SettingsCard {
                HStack(spacing: 12) {
                    SettingsIcon("point.3.connected.trianglepath.dotted", .indigo, size: 38)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 7) {
                            Text("Мост KKTun")
                            Circle().fill(model.bridgeIssue != nil ? Color.orange : snapshot.ready ? .green : .secondary)
                                .frame(width: 7, height: 7)
                        }
                        if let issue = model.bridgeIssue {
                            Text(issue).font(.callout).foregroundStyle(.secondary)
                        } else if snapshot.ready {
                            Rates(rate: snapshot.bridge.rate).font(.system(size: 12)).foregroundStyle(.secondary)
                        } else {
                            Text("Проверяем соединение…").font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if snapshot.ready { TrafficSparkline(history: snapshot.bridge.history) }
                }
                .padding(.vertical, 12).frame(minHeight: 66)
            }
            SettingsCard {
                SettingsRow("Запускать при входе") {
                    if model.login == .requiresApproval {
                        Button("Разрешить в macOS…") { model.changeLogin() }
                    } else {
                        Toggle("Запускать при входе", isOn: Binding(get: { model.login == .enabled },
                                                               set: { _ in model.changeLogin() })).labelsHidden()
                    }
                }
                Divider()
                SettingsRow("Скорость моста в строке меню") {
                    Toggle("Скорость моста", isOn: $showRate).labelsHidden()
                        .onChange(of: showRate) { model.onChange?() }
                }
                Divider()
                SettingsRow("Показывать группы без сеансов", detail: "Скрытые группы появятся при запуске процесса.") {
                    Toggle("Показывать группы без сеансов", isOn: $showInactive).labelsHidden()
                        .onChange(of: showInactive) { model.onChange?() }
                }
            }
            VStack(alignment: .leading, spacing: 12) {
                Text("Контроль трафика").padding(.horizontal, 12).padding(.top, 8)
                SettingsCard {
                    SettingsRow("Контроль обхода прокси", detail: "Отслеживает все порты и дочерние команды без блокировки.") {
                        Toggle("Контроль обхода прокси", isOn: model.auditBinding).labelsHidden()
                    }
                    Divider()
                    SettingsRow("Сетевой фильтр", detail: filter.status.state == .off ? nil : filter.status.message) {
                        if filter.status.state == .off { Text("Выключен").foregroundStyle(.secondary) }
                        Button("Настроить…") { sheet = .protection(nil) }
                    }
                    Divider()
                    SettingsRow("Сетевые расширения macOS") {
                        Button { SMAppService.openSystemSettingsLoginItems() } label: {
                            Label("Открыть", systemImage: "arrow.up.forward")
                        }
                    }
                }
            }
        }
    }

    private func change(_ action: WatchChange.Action, _ group: WatchGroup) {
        do {
            try model.saveChange(WatchChange(action: action, name: group.name), editing: group)
            error = nil
        } catch { self.error = (error as? BarError)?.description ?? "Не удалось изменить группу" }
    }

    private func groupSettings(_ provider: Provider) -> some View {
        let group = provider.group
        let rule = filter.status.rules.first { $0.group == group.name }
        return Group {
            VStack(spacing: 0) {
                SettingsIcon(group: group, size: 54)
                Text(group.label).font(.system(size: 24, weight: .bold))
                    .lineLimit(2).help(group.label).padding(.top, 14)
                Text(status(provider)).foregroundStyle(.secondary).lineLimit(2)
                    .help(status(provider)).padding(.top, 6)
            }
            .multilineTextAlignment(.center).frame(maxWidth: .infinity)
            .padding(.top, 16).padding(.bottom, 42)
            SettingsCard {
                SettingsRow("Процессы") {
                    Text(group.processes.joined(separator: ", ")).foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                }
                Divider()
                SettingsRow("Порты") {
                    Text(group.ports.map(String.init).joined(separator: ", ")).foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                }
                Divider()
                SettingsRow("Ожидаемый маршрут") {
                    Text(group.expected.title).foregroundStyle(.secondary)
                    Button("Изменить…") { sheet = .editor(group) }
                }
            }
            VStack(alignment: .leading, spacing: 12) {
                Text("Правила группы").padding(.horizontal, 12).padding(.top, 8)
                SettingsCard {
                    SettingsRow("Предупреждения об обходах", detail: model.snapshot.audit.enabled
                                ? "Маршруты, дочерние команды и исключения"
                                : "Контроль обхода выключен в общих настройках") {
                        Button("Настроить…") { sheet = .audit(group) }
                    }
                    Divider()
                    SettingsRow("Блокировка") {
                        Text(rule?.mode.title ?? "Выключена").foregroundStyle(.secondary)
                        Button("Настроить…") { sheet = .protection(group.name) }
                            .disabled(!group.enabled && rule == nil)
                    }
                }
            }
            if rule == nil {
                Button(role: .destructive) { deleting = group } label: {
                    Label("Удалить группу…", systemImage: "trash").foregroundStyle(.red)
                }
                .disabled(filter.busy).frame(maxWidth: .infinity, alignment: .trailing)
            } else {
                Text("Чтобы отключить или удалить группу, сначала выключите блокировку.").foregroundStyle(.secondary)
            }
        }
    }
}
