import AppKit
import SwiftUI

@main @MainActor
final class App: NSObject, NSApplicationDelegate, NSPopoverDelegate, NSWindowDelegate {
    private let model = Monitor()
    private let popover = NSPopover()
    private var outsideClickMonitor: Any?
    private var keyMonitor: Any?
    private var settingsWindow: NSWindow?
    private var item: NSStatusItem!
    private var timer: Timer?
    private var control: ControlSocket?
    private var lastSymbol: String?
    private var showAtStart = false

    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "--nettop-stream" { NettopStream.runChild() }
        let cli = (CommandLine.arguments[0] as NSString).lastPathComponent == "kktun-bar"
        let command = args.first.map { !$0.hasPrefix("-") || $0 == "--help" || $0 == "-h" || $0 == "--json" } ?? false
        let snapshot = args.contains("--snapshot") &&
            ["--snapshot", "--show", "--dark", "--check", "--audit", "--protection", "--protection-history"].contains(args.first ?? "")
        // When started through the CLI symlink, Bundle.main loses the extension and its team ID.
        if snapshot && cli, let binary = ProcessImage.executable(pid: getpid()),
           binary.hasSuffix("/Contents/MacOS/KKTunBar"), let executable = strdup(binary) {
            CommandLine.unsafeArgv[0] = executable
            execv(executable, CommandLine.unsafeArgv)
            perror("KKTunBar")
            exit(1)
        }
        if !snapshot, cli || command {
            BarCLI.run(args)
        }
        let application = NSApplication.shared
        let delegate = App()
        application.setActivationPolicy(.accessory)
        application.delegate = delegate
        withExtendedLifetime(delegate) { application.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let args = CommandLine.arguments
        if args.contains("--snapshot") {
            Task { await capture(args) }
            return
        }
        if let identifier = Bundle.main.bundleIdentifier,
           NSRunningApplication.runningApplications(withBundleIdentifier: identifier).contains(where: {
               $0.processIdentifier != ProcessInfo.processInfo.processIdentifier
           }) {
            NSApp.terminate(nil)
            return
        }
        do {
            control = try ControlSocket(registration: { [model] in model.registerThread($0) }) {
                [model] command in try await model.handle(command)
            }
        } catch {
            model.notice = (error as? BarError)?.description ?? "Локальный API недоступен"
        }
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.target = self
        item.button?.action = #selector(toggle)
        item.button?.imagePosition = .imageLeading
        item.button?.setAccessibilityLabel("KKTun Bar")
        item.button?.font = .monospacedDigitSystemFont(ofSize: 11, weight: .medium)
        item.button?.addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
                                                    owner: self, userInfo: nil))
        preparePopup()
        model.openSettings = { [weak self] in self?.showSettings() }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self, self.popover.isShown || self.settingsWindow?.isKeyWindow == true,
                  event.modifierFlags.intersection([.command, .option, .shift, .control]) == .command else { return event }
            if event.charactersIgnoringModifiers == "," || event.keyCode == 43 {
                if !event.isARepeat { self.showSettings() }
                return nil
            }
            if event.charactersIgnoringModifiers == "w" || event.keyCode == 13,
               self.settingsWindow?.isKeyWindow == true {
                self.settingsWindow?.performClose(nil)
                return nil
            }
            return event
        }
        showAtStart = args.contains("--show")
        model.onChange = { [weak self] in self?.updateStatus() }
        model.openAudit = { [weak self] in
            guard let self, !self.popover.isShown else { return }
            self.toggle()
        }
        updateStatus()
        model.refresh(hidden: true)
        model.filter.check(force: true)
        resetTimer()
    }

    private func resetTimer() {
        let frequent = popover.isShown || UserDefaults.standard.bool(forKey: "showRate")
        let native = model.snapshot.source == .nstat && (popover.isShown || model.snapshot.auditing)
        let interval = native ? 1.0 : frequent ? 1.5 : 4.5
        guard timer?.timeInterval != interval else { return }
        timer?.invalidate()
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        timer.tolerance = native ? 0.05 : 0.25
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    private func preparePopup() {
        let controller = NSHostingController(rootView: Dashboard(model: model))
        controller.sizingOptions = [.preferredContentSize]
        popover.contentViewController = controller
        popover.delegate = self
        popover.behavior = .transient
        popover.animates = false
    }

    private func showSettings() {
        if popover.isShown { popover.performClose(nil) }
        if settingsWindow == nil {
            let window = BarSettings.window(model: model)
            window.delegate = self
            settingsWindow = window
        }
        model.settingsVisible = true
        model.filter.check(force: true)
        model.refresh()
        NSApp.activate(ignoringOtherApps: true)
        settingsWindow?.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        model.settingsVisible = false
    }

    func popoverDidShow(_ notification: Notification) {
        if timer != nil { resetTimer() }
        // A transient popover can stay open when the menu bar app never became active.
        let clicks: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        outsideClickMonitor = NSEvent.addGlobalMonitorForEvents(matching: clicks) { [weak self] event in
            guard let self else { return }
            // MenuBarAgent can report the same click before the status button calls toggle().
            if event.type == .leftMouseDown, self.item.button?.window?.frame.contains(event.locationInWindow) == true { return }
            self.popover.performClose(nil)
        }
    }

    func popoverWillClose(_ notification: Notification) {
        model.setPanelVisible(false)
        model.showingAudit = false
        model.showingProtection = false
        if let outsideClickMonitor {
            NSEvent.removeMonitor(outsideClickMonitor)
            self.outsideClickMonitor = nil
        }
        model.hideExits()
    }

    func popoverDidClose(_ notification: Notification) {
        if timer != nil { resetTimer() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let keyMonitor { NSEvent.removeMonitor(keyMonitor) }
        model.stopStream()
    }

    private func tick() {
        model.filter.check()
        if popover.isShown || model.snapshot.auditing { model.periodicRefresh() }
        else { model.refresh(hidden: !model.settingsVisible) }
    }

    @objc(mouseEntered:) private func mouseEntered(with event: NSEvent) {
        if !popover.isShown { model.refresh() }
    }

    @objc(mouseExited:) private func mouseExited(with event: NSEvent) {}

    private func updateStatus() {
        if timer != nil { resetTimer() }
        guard let button = item?.button else { return }
        let s = model.snapshot
        let waiting = s.date == nil && s.problem == nil
        let connected = s.ready && model.check?.failed != true && s.warnings.isEmpty && model.configError == nil
        let symbol = waiting ? "ellipsis.circle" :
            !connected ? "exclamationmark.triangle.fill" :
            s.active ? "arrow.up.arrow.down.circle.fill" : "arrow.up.arrow.down.circle"
        if lastSymbol != symbol {
            lastSymbol = symbol
            let icon = NSImage(systemSymbolName: symbol, accessibilityDescription: "KKTun Bar")
            // Tinting NSStatusBarButton also turns the title black on dark menu bars.
            if !waiting && !connected,
               let warning = icon?.withSymbolConfiguration(.init(paletteColors: [.black, .systemOrange])) {
                warning.isTemplate = false
                button.image = warning
            } else {
                button.image = icon
            }
        }
        let rate = s.bridge.rate
        let speed = max(rate.down, rate.up)
        let arrow = rate.down >= rate.up ? "↓" : "↑"
        let title = UserDefaults.standard.bool(forKey: "showRate") && s.ready
            ? " \(arrow)\(Bytes.format(speed))/с" : " KT"
        if button.title != title { button.title = title }
        let status = model.bridgeIssue ?? (waiting ? "Проверка" : "Мост запущен")
        let summary = "\(status) · ↓ \(Bytes.format(rate.down))/с · ↑ \(Bytes.format(rate.up))/с"
        let groups = s.panelGroups(showInactive: UserDefaults.standard.bool(forKey: "showInactiveGroups"))
            .map { "\($0.group.name): \($0.describe(s))" }
        let tip = ([summary] + [model.configError].compactMap { $0 } + s.warnings + groups).joined(separator: "\n")
        if button.toolTip != tip { button.toolTip = tip }
        if showAtStart && s.date != nil {
            showAtStart = false
            toggle()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if settingsWindow?.isVisible == true { showSettings() }
        else if !popover.isShown { toggle() }
        return true
    }

    @objc private func toggle() {
        if popover.isShown { popover.performClose(nil); return }
        guard let button = item?.button else { return }
        model.setPanelVisible(true)
        // Activating after the transient popover appears can switch Spaces and dismiss it.
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        if popover.isShown { popover.contentViewController?.view.window?.makeKey() }
        else { model.setPanelVisible(false) }
    }

    private func capture(_ args: [String]) async {
        guard let index = args.firstIndex(of: "--snapshot"), args.indices.contains(index + 1) else { exit(2) }
        let sampler = Sampler()
        do {
            var store = WatchStore()
            try store.reload(create: false)
            var config = store.current
            if args.contains("--audit") {
                config.audit = true
                model.showingAudit = true
            }
            model.initialBlockHistory = args.contains("--protection-history")
            model.showingProtection = model.initialBlockHistory || args.contains("--protection")
            model.snapshot.configure(config)
            model.refreshDomains()
            _ = await model.filter.read()
            if args.contains("--show") {
                item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
                preparePopup()
                updateStatus()
            }
            for step in 0..<5 {
                let sample = try await sampler.read(previous: model.snapshot)
                model.objectWillChange.send()
                model.snapshot.update(sample)
                if let button = item?.button {
                    updateStatus()
                    if !popover.isShown { popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY) }
                }
                if step == 1 && args.contains("--check") {
                    model.showExits(await ExitCheck.perform(model.snapshot))
                }
                if step != 4 { try await Task.sleep(for: .seconds(1)) }
            }
            let s = model.snapshot
            print("Network source \(s.source.rawValue)")
            print("HTTP \(s.http) SOCKS \(s.socks) \(s.host) \(s.endpoint) \(s.device) · \(s.clients) sockets")
            print(s.enabled.map { "\($0.group.name) \($0.count) \($0.describe(s))" }.joined(separator: " · "))
            print((["Bridge observed \(s.bridge.total)", "Wire \(s.wire.total)"] +
                  s.enabled.map { "\($0.group.name) \($0.meter.total)" }).joined(separator: " · "))
            for warning in s.warnings { print("⚠ \(warning)") }
            if let counters = s.counters { print("KKTun PID \(counters.pid) · accepted \(counters.socks.accepted)") }
            if let check = model.check { print("Bridge \(check.bridge ?? "no response") · system \(check.system ?? "no response")") }
            let view: NSView
            var previewWindow: NSWindow?
            defer { withExtendedLifetime(previewWindow) {} }
            if args.contains("--show") {
                updateStatus()
                try await Task.sleep(for: .milliseconds(500))
                guard popover.isShown, let live = popover.contentViewController?.view else { exit(3) }
                print("Menu item \(item.button?.bounds.size ?? .zero) · popup \(live.bounds.size), fitting \(live.fittingSize)")
                view = live
            } else {
                view = NSHostingView(rootView: Dashboard(model: model).background(Color(nsColor: .windowBackgroundColor)))
                let window = NSWindow(contentRect: .zero, styleMask: [.borderless], backing: .buffered, defer: false)
                previewWindow = window
                window.appearance = NSAppearance(named: args.contains("--dark") ? .darkAqua : .aqua)
                window.contentView = view
                window.setContentSize(view.fittingSize)
                window.displayIfNeeded()
                try await Task.sleep(for: .milliseconds(200))
            }
            view.layoutSubtreeIfNeeded()
            guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { exit(1) }
            view.cacheDisplay(in: view.bounds, to: rep)
            guard let png = rep.representation(using: .png, properties: [:]) else { exit(1) }
            try png.write(to: URL(fileURLWithPath: args[index+1]), options: .atomic)
            exit(0)
        } catch { print("Snapshot failed: \(error)"); exit(1) }
    }
}
