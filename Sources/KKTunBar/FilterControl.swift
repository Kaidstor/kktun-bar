import Foundation
import Combine
@preconcurrency import NetworkExtension
@preconcurrency import SystemExtensions

@MainActor
final class FilterInstaller: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    private var completion: CheckedContinuation<Void, Error>?

    func activate() async throws {
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: FilterID.provider, queue: .main)
        try await submit(request)
        try await FilterInstaller().verifyInstalled()
    }

    func verifyInstalled() async throws {
        try await submit(.propertiesRequest(forExtensionWithIdentifier: FilterID.provider, queue: .main))
    }

    private func submit(_ request: OSSystemExtensionRequest) async throws {
        request.delegate = self
        defer { withExtendedLifetime(self) {} }
        try await withCheckedThrowingContinuation { continuation in
            completion = continuation
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        let current = properties.filter { $0.isEnabled && !$0.isUninstalling && !$0.isAwaitingUserApproval }
        guard current.count == 1, let installed = current.first,
              installed.bundleIdentifier == FilterID.provider,
              installed.bundleVersion == Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
              installed.bundleShortVersion == Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
              let info = Bundle(url: installed.url)?.infoDictionary?["NetworkExtension"] as? [String: Any],
              info["NEMachServiceName"] as? String == FilterID.service else {
            finish(BarError("Установленное расширение не соответствует версии панели. Настройки не изменены."))
            return
        }
        finish()
    }

    private func finish(_ error: Error? = nil) {
        guard let completion else { return }
        self.completion = nil
        if let error { completion.resume(throwing: error) }
        else { completion.resume() }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        finish(BarError("Разрешите KKTun Bar Filter в настройках расширений macOS и повторите включение."))
    }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if result == .completed { finish() }
        else { finish(BarError("macOS просит перезагрузить Mac. После этого повторите включение.")) }
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        finish(BarError("macOS не активировала фильтр. \(error.localizedDescription)"))
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        ext.bundleVersion.compare(existing.bundleVersion, options: .numeric) == .orderedAscending ? .cancel : .replace
    }
}

private final class NotificationToken: @unchecked Sendable {
    private let token: NSObjectProtocol
    init(_ token: NSObjectProtocol) { self.token = token }
    deinit { NotificationCenter.default.removeObserver(token) }
}

private final class ReceiptClient: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: NSXPCConnection?

    deinit { invalidate() }

    func invalidate() {
        drop(nil)
    }

    private func activeConnection() -> NSXPCConnection {
        lock.withLock {
            if let connection { return connection }
            let conn = NSXPCConnection(machServiceName: FilterID.service, options: .privileged)
            conn.setCodeSigningRequirement(FilterID.requirement(FilterID.provider))
            conn.remoteObjectInterface = NSXPCInterface(with: FilterReporting.self)
            conn.interruptionHandler = { [weak self, weak conn] in self?.drop(conn) }
            conn.invalidationHandler = { [weak self, weak conn] in self?.drop(conn) }
            conn.resume()
            connection = conn
            return conn
        }
    }

    private func drop(_ target: NSXPCConnection?) {
        let old = lock.withLock { () -> NSXPCConnection? in
            guard let current = connection, target == nil || current === target else { return nil }
            connection = nil
            return current
        }
        old?.invalidate()
    }

    func fetch() async throws -> FilterReceipt? {
        let data = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
            final class PendingCall: @unchecked Sendable {
                private let lock = NSLock()
                private var continuation: CheckedContinuation<Data?, Error>?
                private var timeout: DispatchWorkItem?

                init(_ continuation: CheckedContinuation<Data?, Error>) {
                    self.continuation = continuation
                }

                func setTimeout(_ work: DispatchWorkItem) {
                    lock.withLock {
                        if continuation != nil { timeout = work }
                        else { work.cancel() }
                    }
                }

                func finish(_ data: Data?, error: Error? = nil) {
                    let cont = lock.withLock { () -> CheckedContinuation<Data?, Error>? in
                        timeout?.cancel()
                        timeout = nil
                        defer { continuation = nil }
                        return continuation
                    }
                    guard let cont else { return }
                    if let error { cont.resume(throwing: error) }
                    else { cont.resume(returning: data) }
                }
            }

            let call = PendingCall(continuation)
            let conn = activeConnection()
            let timeout = DispatchWorkItem { [weak self, weak conn] in
                self?.drop(conn)
                call.finish(nil, error: BarError("Фильтр не ответил вовремя."))
            }
            call.setTimeout(timeout)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5, execute: timeout)

            let remote = conn.remoteObjectProxyWithErrorHandler { [weak self, weak conn] _ in
                self?.drop(conn)
                call.finish(nil)
            }
            guard let provider = remote as? FilterReporting else {
                drop(conn)
                call.finish(nil)
                return
            }
            provider.snapshot { call.finish($0) }
        }
        return try data.map { try JSONDecoder().decode(FilterReceipt.self, from: $0) }
    }
}

@MainActor
final class FilterControl: ObservableObject {
    @Published private(set) var status = BlockStatus(state: .off)
    @Published private(set) var busy = false
    @Published private(set) var error: String?
    private var lastCheck = Date.distantPast
    private var running: Task<Void, Never>?
    private let available: Bool
    private let receiptClient = ReceiptClient()
    private var configObserver: NotificationToken?
    private var cachedPolicy: BlockPolicy?
    private var preferencesLoaded = false
    private var preferencesDirty = true
    private var uiObservers = 0

    init() {
        let ext = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/" + FilterID.provider + ".systemextension")
        if #available(macOS 15, *), FileManager.default.fileExists(atPath: ext.path),
           FilterID.team.count == 10 {
            available = true
            status = BlockStatus(state: .unconfirmed, detail: "Проверяем состояние фильтра")
            let token = NotificationCenter.default.addObserver(
                forName: .NEFilterConfigurationDidChange,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleConfigurationChange()
                }
            }
            configObserver = NotificationToken(token)
        } else {
            available = false
            status = BlockStatus(state: .unavailable, detail: "Нужны macOS 15 или новее и сборка с подписанным фильтром.")
        }
    }

    func beginUIObserving() {
        uiObservers += 1
    }

    func endUIObserving() {
        uiObservers = max(0, uiObservers - 1)
    }

    private func setStatus(_ next: BlockStatus) {
        if status != next { status = next }
    }

    private func handleConfigurationChange() {
        preferencesDirty = true
        if !busy { check(force: true) }
    }

    private func load(forceReload: Bool = false) async throws -> BlockPolicy? {
        if !forceReload && preferencesLoaded && !preferencesDirty {
            return cachedPolicy
        }
        let manager = NEFilterManager.shared()
        try await manager.loadFromPreferences()
        guard let cfg = manager.providerConfiguration else {
            guard !manager.isEnabled else { throw BarError("Не удалось определить владельца фильтра macOS") }
            cachedPolicy = nil
            preferencesLoaded = true
            preferencesDirty = false
            return nil
        }
        guard cfg.filterDataProviderBundleIdentifier == FilterID.provider else {
            throw BarError("Настройки принадлежат другому сетевому фильтру. Изменения отменены.")
        }
        guard manager.isEnabled else {
            cachedPolicy = nil
            preferencesLoaded = true
            preferencesDirty = false
            return nil
        }
        guard let raw = cfg.vendorConfiguration?[FilterID.policyKey] as? Data,
              let policy = try? JSONDecoder().decode(BlockPolicy.self, from: raw),
              policy.uid == geteuid() else {
            throw BarError("Правила фильтра недоступны этому пользователю. Проверьте настройки сети macOS.")
        }
        cachedPolicy = policy
        preferencesLoaded = true
        preferencesDirty = false
        return policy
    }

    private func refreshStatus(afterSave: Bool = false, forceReloadPreferences: Bool = false) async throws {
        if let policy = try await load(forceReload: forceReloadPreferences || afterSave) {
            var result = BlockStatus.verify(policy, receipt: try await receiptClient.fetch())
            // saveToPreferences may complete while the system is still starting the provider.
            if afterSave && result.state != .active {
                try await Task.sleep(for: .milliseconds(500))
                result = .verify(policy, receipt: try await receiptClient.fetch())
            }
            setStatus(result)
        } else if afterSave || !status.rules.isEmpty {
            // NEFilterManager saves the flag before stopFilter retires the old policy.
            try await Task.sleep(for: .milliseconds(150))
            var live = try await receiptClient.fetch()
            for _ in 0..<4 {
                guard live != nil else { break }
                try await Task.sleep(for: .milliseconds(200))
                live = try await receiptClient.fetch()
            }
            if let live {
                setStatus(BlockStatus(state: .unconfirmed, rules: live.policy.rules,
                                      detail: "macOS выключает фильтр. Предыдущие правила ещё действуют."))
            } else {
                receiptClient.invalidate()
                setStatus(BlockStatus(state: .off))
            }
        } else {
            receiptClient.invalidate()
            setStatus(BlockStatus(state: .off))
        }
        lastCheck = Date()
    }

    func check(force: Bool = false) {
        guard available, !busy, running == nil else { return }
        if !force {
            if status.state == .off && !preferencesDirty { return }
            if uiObservers == 0 && status.state == .active && !preferencesDirty { return }
            if Date().timeIntervalSince(lastCheck) < 5 { return }
        }
        let reloadPrefs = force || !preferencesLoaded || preferencesDirty
        running = Task {
            defer { running = nil }
            do { try await refreshStatus(forceReloadPreferences: reloadPrefs) }
            catch {
                lastCheck = Date()
                setStatus(BlockStatus(state: .unconfirmed, rules: status.rules,
                                      detail: "Не удалось проверить фильтр. " + error.localizedDescription))
            }
        }
    }

    func read(history: Bool = false) async -> BlockStatus {
        check(force: true)
        await running?.value
        return status.report(history: history)
    }

#if !APP_STORE
    func checkWatch(_ change: WatchChange) throws {
        if busy { throw BarError("Дождитесь сохранения блокировки") }
        guard change.action == .disable || change.action == .remove || change.rename != nil || !change.processes.isEmpty else { return }
        if status.rules.contains(where: { $0.group.lowercased() == change.name.lowercased() }) {
            throw BarError("Сначала отключите блокировку этой группы. Правила хранятся отдельно в macOS.")
        }
    }

#endif
    func apply(_ change: BlockChange?, groups: [WatchGroup]) async throws {
        guard available else { throw BarError(status.message) }
        guard !busy else { throw BarError("Изменения фильтра уже применяются") }
        busy = true
        error = nil
        defer { busy = false }
        await running?.value
        do {
            let previous = try await load(forceReload: true)
            let rules = try change?.updating(previous?.rules ?? [], groups: groups) ?? []
            if rules == (previous?.rules ?? []) {
                try await refreshStatus()
                guard status.rules == rules else { throw BarError("Настройки изменились. Повторите команду.") }
                if status.state == .off || status.state == .active { return }
            }
            setStatus(BlockStatus(state: .pending, rules: previous?.rules ?? []))
            if !rules.isEmpty {
                guard Bundle.main.bundleURL.resolvingSymlinksInPath().deletingLastPathComponent().path == "/Applications" else {
                    throw BarError("Для включения установите подписанную панель в /Applications.")
                }
                let installer = FilterInstaller()
                try await installer.activate()
                guard try await load(forceReload: true) == previous else {
                    throw BarError("Правила изменились во время установки. Откройте настройки заново.")
                }
            }
            let policy = BlockPolicy(uid: geteuid(), versions: rules.isEmpty ? "" : ClaudeCode.versions, rules: rules)
            try await save(policy)
            do {
                try await refreshStatus(afterSave: true)
                guard status.rules == rules, status.state == (rules.isEmpty ? .off : .active) else {
                    throw BarError("Фильтр не подтвердил новые настройки.")
                }
            } catch {
                guard !rules.isEmpty else { throw error }
                // Never re-enable a filter that the user turned off during the handshake.
                guard try await load(forceReload: true) == policy else { throw error }
                do {
                    try await save(previous ?? BlockPolicy(uid: geteuid(), versions: "", rules: []))
                    try await refreshStatus(afterSave: true)
                } catch {
                    throw BarError("Не удалось восстановить настройки. Отключите KKTun Bar в разделе «Сеть» настроек macOS.")
                }
                if previous == nil && status.state == .off {
                    throw BarError("Нет подтверждения от расширения. Фильтр автоматически выключен.")
                }
                throw BarError("Нет подтверждения от расширения. Проверьте состояние прежних правил.")
            }
        } catch {
            let message = (error as? BarError)?.description ?? "Ошибка фильтра macOS. " + error.localizedDescription
            self.error = message
            do { try await refreshStatus(forceReloadPreferences: true) }
            catch { setStatus(BlockStatus(state: .unconfirmed, rules: status.rules, detail: message)) }
            throw BarError(message)
        }
    }

    private func save(_ policy: BlockPolicy) async throws {
        let manager = NEFilterManager.shared()
        let cfg = NEFilterProviderConfiguration()
        cfg.filterSockets = true
        cfg.filterDataProviderBundleIdentifier = FilterID.provider
        cfg.vendorConfiguration = [FilterID.policyKey: try JSONEncoder().encode(policy)]
        manager.providerConfiguration = cfg
        manager.localizedDescription = "KKTun Bar"
        manager.isEnabled = !policy.rules.isEmpty
        try await manager.saveToPreferences()
        cachedPolicy = policy.rules.isEmpty ? nil : policy
        preferencesLoaded = true
        preferencesDirty = false
    }
}
