import Foundation
import Network
import SystemConfiguration

private enum ReadError: Error { case tool(String), invalidOutput }

private func runAsync(_ binary: String, _ arguments: [String], timeout: Double = 3) async throws -> String {
    try await withCheckedThrowingContinuation { continuation in
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binary)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice

        final class State: @unchecked Sendable {
            let lock = NSLock()
            var data = Data()
            var eof = false
            var exited = false
            var status: Int32 = 0
            var finished = false
            var deadline: DispatchWorkItem?
            let continuation: CheckedContinuation<String, Error>
            let binary: String
            let handle: FileHandle

            init(_ continuation: CheckedContinuation<String, Error>, binary: String, handle: FileHandle) {
                self.continuation = continuation
                self.binary = binary
                self.handle = handle
            }

            func complete(error: Error? = nil) {
                let result: Result<String, Error>? = lock.withLock {
                    guard !finished else { return nil }
                    if let error {
                        finished = true
                        deadline?.cancel()
                        deadline = nil
                        return .failure(error)
                    }
                    guard exited && eof else { return nil }
                    finished = true
                    deadline?.cancel()
                    deadline = nil
                    if status == 0 {
                        return .success(String(decoding: data, as: UTF8.self))
                    }
                    return .failure(ReadError.tool(binary))
                }
                guard let result else { return }
                handle.readabilityHandler = nil
                try? handle.close()
                continuation.resume(with: result)
            }
        }

        let handle = pipe.fileHandleForReading
        let state = State(continuation, binary: binary, handle: handle)

        handle.readabilityHandler = { fh in
            let chunk = fh.availableData
            if chunk.isEmpty {
                fh.readabilityHandler = nil
                state.lock.withLock { state.eof = true }
                state.complete()
            } else {
                state.lock.withLock {
                    if !state.finished { state.data.append(chunk) }
                }
            }
        }

        process.terminationHandler = { proc in
            state.lock.withLock {
                state.exited = true
                state.status = proc.terminationStatus
            }
            state.complete()
        }

        let deadline = DispatchWorkItem {
            if process.isRunning { process.terminate() }
            state.complete(error: ReadError.tool(binary))
        }
        state.lock.withLock { state.deadline = deadline }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout, execute: deadline)

        do {
            try process.run()
            // Close the parent's write end so the read handle observes EOF immediately on child exit.
            try? pipe.fileHandleForWriting.close()
        } catch {
            state.complete(error: error)
        }
    }
}

struct KkProxyStatus: Decodable {
    struct Profile: Decodable { let remarks: String }
    let ok: Bool
    let schema: String
    let transport: String
    let vpnStatus: String
    let freshness: String
    let runningProfileStatus: String
    let runningProfile: Profile?

    static func profileName(from response: String) -> String? {
        guard let status = try? JSONDecoder().decode(Self.self, from: Data(response.utf8)),
              status.ok, status.schema == "kkproxy-local-status/v1", status.transport == "xpc",
              status.vpnStatus == "connected", status.freshness == "live",
              status.runningProfileStatus == "running",
              let name = status.runningProfile?.remarks.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty, name != "—" else { return nil }
        return name
    }
}

struct VPNProfileCache {
    private var last: (vpn: VPN, date: Date)?

    mutating func cached(_ connection: VPN, at now: Date) -> VPN? {
        guard !connection.device.isEmpty else {
            last = nil
            return connection
        }
        // macOS can reuse the same utun number after a reconnect.
        if let last, last.vpn.device == connection.device, last.vpn.connectTime == connection.connectTime,
           (0..<10).contains(now.timeIntervalSince(last.date)) {
            return last.vpn
        }
        return nil
    }

    mutating func store(_ connection: VPN, profile: String?, at now: Date) -> VPN {
        var vpn = connection
        vpn.profile = profile ?? ""
        last = (vpn, now)
        return vpn
    }

    mutating func resolve(_ connection: VPN, at now: Date, lookup: () -> String?) -> VPN {
        if let hit = cached(connection, at: now) { return hit }
        return store(connection, profile: lookup(), at: now)
    }
}

private struct Overlay: Decodable {
    struct Table: Decodable {
        struct Host: Decodable { let ip: String; let name: String }
        let hosts: [Host]
        let overlay_ip: String?
    }
    let data: Table
}

private struct LaunchSpec: Sendable {
    let programArguments: [String]
    let commHints: Set<String>

    static func load(label: String, home: URL) -> Self? {
        let url = home.appendingPathComponent("Library/LaunchAgents/\(label).plist")
        guard let data = try? Data(contentsOf: url),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let args = plist["ProgramArguments"] as? [String], !args.isEmpty else { return nil }
        var hints = Set<String>()
        func addHint(_ path: String) {
            let name = URL(fileURLWithPath: path).lastPathComponent
            if !name.isEmpty { hints.insert(String(name.prefix(Int(MAXCOMLEN))).lowercased()) }
        }
        addHint(args[0])
        if let raw = try? Data(contentsOf: URL(fileURLWithPath: args[0])), raw.count <= 1024,
           let text = String(data: raw, encoding: .utf8), text.hasPrefix("#!") {
            for line in text.split(whereSeparator: \.isNewline) {
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.first == "exec", parts.count >= 2 {
                    addHint(String(parts[1]))
                }
            }
        }
        return Self(programArguments: args, commHints: hints)
    }

    func matches(argv: [String]) -> Bool {
        if programArguments.count > 1 {
            return argv.count == programArguments.count &&
                argv.dropFirst().elementsEqual(programArguments.dropFirst())
        }
        guard let first = programArguments.first, let actual = argv.first else { return false }
        return actual == first
    }
}

actor Sampler {
    private var threads = T3Registry()

    func registerThread(_ registration: T3Registration) {
        threads.register(registration)
    }

    struct SourceChanged: Error {}
    private var native: NStatClient?
    private var nativeIdleTask: Task<Void, Never>?
    private var retryNative = ContinuousClock.now
    private var watched = [WatchGroup]()
    private var processCapacity = 0

    func suspendNative() {
        nativeIdleTask?.cancel()
        nativeIdleTask = nil
        native = nil
    }

    deinit {
        nativeIdleTask?.cancel()
    }

    private func touchNative() {
        nativeIdleTask?.cancel()
        nativeIdleTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(60))
            guard !Task.isCancelled else { return }
            await self?.suspendNative()
        }
    }

    private let home = FileManager.default.homeDirectoryForCurrentUser
    private var hosts: [String: String] = [:]
    private var homeIP: String?
    private var localNames: [String: String]?
    private var nextLookup = Date.distantPast
    private var vpnConnection: SCNetworkConnection?
    private var vpnScanned = false
    private var socksSpec: LaunchSpec?
    private var httpSpec: LaunchSpec?
    private var specsLoaded = false
    private var tunnelNames = TunnelNames()
    private var profileCache = VPNProfileCache()
    private var idleInstants = [TimeInterval]()
    private var lastPoll = Date.distantPast
    private lazy var counterPath = home.appendingPathComponent(".local/state/kktun-agy/traffic.sock").path
    private lazy var logPath = home.appendingPathComponent(".local/state/kktun-agy/ru.kaidstor.kktun-agy-connect.stderr.log").path
    private var logStamp: stat?
    private var cachedConnect: Date?

    private func counters(pid: Int?, whileWaiting: () -> Void = {}) -> ProxyCounters? {
        guard let pid else { return nil }
        return ProxyCounters.read(path: counterPath, pid: pid, whileWaiting: whileWaiting)
    }

    private static func runningName(home: URL) async -> String? {
        // The helper's status operation queries XPC without opening the subscription catalog.
        let directories = [home.appendingPathComponent("Applications"), URL(fileURLWithPath: "/Applications")]
        let helpers = directories.map { $0.appendingPathComponent("Net Kai.app/Contents/MacOS/net-kai-profile").path }
        guard let helper = helpers.first(where: { FileManager.default.isExecutableFile(atPath: $0) }),
              let response = try? await runAsync(helper, ["kkproxy-status"], timeout: 1.5) else { return nil }
        return KkProxyStatus.profileName(from: response)
    }

    private func recentConnect() -> Date? {
        var stamp = stat()
        guard stat(logPath, &stamp) == 0 else { logStamp = nil; return nil }
        if let old = logStamp, old.st_dev == stamp.st_dev, old.st_ino == stamp.st_ino,
           old.st_size == stamp.st_size, old.st_mtimespec.tv_sec == stamp.st_mtimespec.tv_sec,
           old.st_mtimespec.tv_nsec == stamp.st_mtimespec.tv_nsec { return cachedConnect }
        logStamp = nil
        guard let log = FileHandle(forReadingAtPath: logPath) else { return nil }
        defer { try? log.close() }
        guard let end = try? log.seekToEnd(), end > 0 else { return nil }
        try? log.seek(toOffset: end - min(end, 4096))
        guard let raw = try? log.read(upToCount: 4096) else { return nil }
        cachedConnect = Self.lastConnect(in: String(decoding: raw, as: UTF8.self))
        logStamp = stamp
        return cachedConnect
    }

    static func lastConnect(in text: String) -> Date? {
        let parser = DateFormatter()
        parser.locale = Locale(identifier: "en_US_POSIX")
        parser.dateFormat = "yyyy-MM-dd HH:mm:ss,SSS"
        for line in text.split(whereSeparator: \.isNewline).reversed() {
            guard line.hasSuffix(":443 via KKTun"), line.dropFirst(23).hasPrefix(" CONNECT ") else { continue }
            if let date = parser.date(from: String(line.prefix(23))) { return date }
        }
        return nil
    }

    private static func lookupOverlay(home: URL) async -> (hosts: [String: String], homeIP: String?) {
        let executable = home.appendingPathComponent(".local/bin/home-kai").path
        guard FileManager.default.isExecutableFile(atPath: executable),
              let json = try? await runAsync(executable, ["status", "--json"], timeout: 1.5),
              let overlay = try? JSONDecoder().decode(Overlay.self, from: Data(json.utf8)) else { return ([:], nil) }
        let table = Dictionary(overlay.data.hosts.map { ($0.ip, $0.name) }, uniquingKeysWith: { first, _ in first })
        return (table, overlay.data.overlay_ip)
    }

    static func serviceID(in list: String) -> String? {
        for line in list.split(whereSeparator: \.isNewline) where line.contains("\"kk-proxy\"") {
            for word in line.split(whereSeparator: \.isWhitespace) {
                if let id = UUID(uuidString: String(word)) { return id.uuidString }
            }
        }
        return nil
    }

    private static func findVPNConnection(named target: String = "kk-proxy") -> SCNetworkConnection? {
        guard let preferences = SCPreferencesCreate(nil, "KKTun Bar" as CFString, nil),
              let all = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] else { return nil }
        for service in all {
            guard let name = SCNetworkServiceGetName(service) as String?, name == target,
                  let id = SCNetworkServiceGetServiceID(service),
                  let connection = SCNetworkConnectionCreateWithServiceID(nil, id, nil, nil),
                  SCNetworkConnectionGetStatus(connection) != .invalid else { continue }
            return connection
        }
        return nil
    }

    private func vpnStatus() -> VPN {
        guard let vpnConnection else { return VPN() }
        switch SCNetworkConnectionGetStatus(vpnConnection) {
        case .connected:
            let info = SCNetworkConnectionCopyExtendedStatus(vpnConnection) as? [String: Any]
            for family in ["IPv4", "IPv6"] {
                if let values = info?[family] as? [String: Any],
                   let name = values["InterfaceName"] as? String, name.hasPrefix("utun") {
                    let vpn = info?["VPN"] as? [String: Any]
                    return VPN(device: name, connectTime: vpn?["ConnectTime"] as? Int)
                }
            }
            return VPN()
        case .disconnected, .connecting, .disconnecting:
            return VPN()
        default:
            self.vpnConnection = nil
            return VPN()
        }
    }

    private func reloadLaunchSpecs() {
        socksSpec = LaunchSpec.load(label: "ru.kaidstor.kktun-agy", home: home)
        httpSpec = LaunchSpec.load(label: "ru.kaidstor.kktun-agy-connect", home: home)
        specsLoaded = true
    }

    private func bridgeJobs(from running: [Int: AuditProcess]) -> (Int?, Int?) {
        if !specsLoaded { reloadLaunchSpecs() }
        var commHints = Set<String>()
        if let socksSpec { commHints.formUnion(socksSpec.commHints) }
        if let httpSpec { commHints.formUnion(httpSpec.commHints) }
        var bestHTTP: (pid: Int, started: Int64)?
        var bestSOCKS: (pid: Int, started: Int64)?
        for (pid, proc) in running where proc.parent == 1 {
            let lower = proc.name.lowercased()
            guard lower.contains("kktun") || lower.hasPrefix("python") || commHints.contains(lower),
                  let argv = ProcessImage.arguments(pid: pid_t(pid)) else { continue }
            let isSOCKS: Bool
            if let socksSpec {
                isSOCKS = socksSpec.matches(argv: argv)
            } else {
                isSOCKS = lower.hasPrefix("kktun") &&
                    (argv.contains("127.0.0.1:10819") || argv.contains { $0.contains("kktun-agy") })
            }
            if isSOCKS, bestSOCKS.map({ proc.started > $0.started }) ?? true {
                bestSOCKS = (pid, proc.started)
                continue
            }
            let isHTTP: Bool
            if let httpSpec {
                isHTTP = httpSpec.matches(argv: argv)
            } else {
                isHTTP = argv.contains { $0.hasSuffix("/kktun-agy/connect.py") || $0.hasSuffix("kktun-agy-connect") }
            }
            if isHTTP, bestHTTP.map({ proc.started > $0.started }) ?? true {
                bestHTTP = (pid, proc.started)
            }
        }
        return (bestHTTP?.pid, bestSOCKS?.pid)
    }

    static func needsPIDFilter(_ previous: Snapshot) -> Bool {
        previous.auditing || previous.enabled.contains { $0.group.processes.contains(ClaudeCode.name) }
    }

    static func processes(_ previous: Snapshot, http: Int?, socks: Int?) -> [String] {
        // A live process tree can exceed 20 filters, and nettop -p claude misses versioned executables.
        if needsPIDFilter(previous) { return [] }
        var names = Set(previous.enabled.flatMap(\.group.processes)).sorted()
        names += [http, socks].compactMap { $0.map(String.init) }
        // Without any -p, nettop would read every process on the Mac.
        return names.isEmpty ? [String(getpid())] : names
    }

    static func nettopArguments(_ processes: [String], stream: Bool) -> [String] {
        let flags = processes.isEmpty ? ["-c", "-nx"] : ["-nx"]
        return flags + ["-L", stream ? "0" : "1", "-J", "interface,state,bytes_in,bytes_out"] +
        (stream ? ["-s", "1"] : []) + processes.flatMap { ["-p", $0] }
    }

    static func nettopNetwork(_ raw: String, scope: AuditScope?, http: Int?, socks: Int?) -> Network? {
        guard let scope else { return Network.parse(raw) }
        let allowed = Set(scope.names.keys).union([http, socks].compactMap { $0 })
        guard var network = Network.parse(raw, allowed: allowed) else { return nil }
        network.owners.merge(scope.names) { _, resolved in resolved }
        return network
    }

    func poll(_ previous: Snapshot, hidden: Bool, frame: NettopFrame? = nil, continuous: Bool = false) async throws -> Sample? {
        let now = Date()
        let elapsed = now.timeIntervalSince(lastPoll)
        lastPoll = now
        if !(0...16).contains(elapsed) { idleInstants.removeAll(); suspendNative() }
        else if hidden, !previous.auditing, previous.ready, let date = previous.date, (0..<60).contains(now.timeIntervalSince(date)) {
            if let current = counters(pid: previous.socksPID), IdleProbe.unchanged(previous, counters: current) {
                var sample = Sample(network: Network(), lastConnect: recentConnect(), counters: current)
                sample.countersOnly = true
                idleInstants.append(sample.instant)
                return sample
            }
            if previous.counters == nil, previous.clients == 0, !previous.active,
               previous.lastConnect == recentConnect(), IdleProbe.unchanged(previous) {
                idleInstants.append(ProcessInfo.processInfo.systemUptime)
                return nil
            }
        }
        defer { idleInstants.removeAll() }
        var sample = try await read(previous: previous, frame: frame)
        sample.idleInstants = idleInstants
        return sample
    }

    func read(previous: Snapshot = Snapshot(), frame: NettopFrame? = nil) async throws -> Sample {
        let now = Date()
        let rescan = nextLookup < now
        if rescan { reloadLaunchSpecs() }
        let groups = previous.enabled.map(\.group)
        let detectClaude = groups.contains { $0.enabled && $0.processes.contains(ClaudeCode.name) }
        let needBridgeScan = rescan || !previous.ready || previous.httpPID == nil || previous.socksPID == nil ||
            kill(Int32(previous.httpPID!), 0) != 0 || kill(Int32(previous.socksPID!), 0) != 0
        let tryNative = ContinuousClock.now >= retryNative
        var runningCache: [Int: AuditProcess]?
        var runningError = false
        if needBridgeScan || tryNative {
            do {
                runningCache = try AuditScope.runningProcesses(at: now, detectClaude: detectClaude,
                                                              capacity: &processCapacity)
            } catch {
                runningError = true
            }
        }
        let http: Int?, socks: Int?
        if !needBridgeScan, let h = previous.httpPID, let s = previous.socksPID {
            (http, socks) = (h, s)
        } else if let runningCache {
            (http, socks) = bridgeJobs(from: runningCache)
        } else {
            (http, socks) = (nil, nil)
        }
        let sameWatches = groups.elementsEqual(watched) {
            $0.name == $1.name && $0.expected == $1.expected && $0.processes == $1.processes && $0.ports == $1.ports
        }
        if !sameWatches || (previous.auditing && previous.audit.sampledAt == nil) {
            suspendNative()
            watched = groups
        }
        if let existing = native, !existing.isWarm() {
            suspendNative()
        }
        var scope: AuditScope?
        var snapshot: Network?
        var interfaces: AuditScope.Interfaces?
        if tryNative {
            if let runningCache, !runningError {
                let current = AuditScope.capture(groups: groups, running: runningCache, includingChildren: previous.auditing)
                do {
                    if native == nil { native = try NStatClient() }
                    // A rescan can change homeIP while awaiting the overlay lookup below.
                    if previous.audit.enabled && !rescan { interfaces = AuditScope.interfaces(for: homeIP) }
                    snapshot = try native?.read(names: current.names, http: http, socks: socks, devices: interfaces?.names)
                    touchNative()
                    if previous.auditing { scope = current }
                } catch {
                    interfaces = nil
                    suspendNative()
                    retryNative = .now.advanced(by: .seconds(60))
                }
            } else {
                suspendNative()
            }
        }
        let network: Network
        if let snapshot {
            network = snapshot
        } else {
            let raw: String
            if let frame {
                guard previous.canStream, http == previous.httpPID, socks == previous.socksPID else { throw SourceChanged() }
                guard frame.date > (previous.date ?? .distantPast) else { throw ReadError.invalidOutput }
                raw = String(decoding: frame.data, as: UTF8.self)
            } else {
                let names = Self.processes(previous, http: http, socks: socks)
                raw = try await runAsync("/usr/bin/nettop", Self.nettopArguments(names, stream: false))
            }
            if Self.needsPIDFilter(previous) {
                if runningCache == nil || frame != nil {
                    runningCache = try? AuditScope.runningProcesses(at: frame?.date ?? Date(), detectClaude: detectClaude,
                                                                   capacity: &processCapacity)
                }
                if let runningCache {
                    scope = AuditScope.capture(groups: groups, running: runningCache, includingChildren: previous.auditing)
                } else {
                    scope = AuditScope(error: "Не удалось получить дерево процессов")
                }
            }
            guard previous.auditing || scope?.error == nil,
                  let parsed = Self.nettopNetwork(raw, scope: scope, http: http, socks: socks)
            else { throw ReadError.invalidOutput }
            network = parsed
        }
        var currentVPN: VPN?
        let current = counters(pid: socks) {
            if !rescan && vpnScanned { currentVPN = vpnStatus() }
        }
        var result = Sample(network: network, httpPID: http, socksPID: socks, counters: current)
        result.lastConnect = recentConnect()
        if rescan || !vpnScanned {
            if vpnConnection.map({ SCNetworkConnectionGetStatus($0) != .connected }) ?? true {
                vpnConnection = Self.findVPNConnection()
            }
            vpnScanned = true
        }
        if rescan {
            let overlay = await Self.lookupOverlay(home: home)
            hosts = overlay.hosts
            homeIP = overlay.homeIP
            localNames = nil
            nextLookup = Date().addingTimeInterval(60)
        }
        if previous.audit.enabled {
            if localNames == nil { localNames = AuditScope.localNames() }
            if var current = scope, let runningCache, current.error == nil {
                threads.attach(to: &current, processes: runningCache, network: network,
                               sampledAt: min(frame?.date ?? now, now))
                scope = current
            }
            result.scope = scope ?? AuditScope()
            result.scope?.homeDevice = (interfaces ?? AuditScope.interfaces(for: homeIP))?.homeDevice
            result.scope?.homeHosts = hosts
            result.scope?.hostnames = localNames ?? [:]
        }
        let connection = currentVPN ?? vpnStatus()
        if let hit = profileCache.cached(connection, at: result.date) {
            result.vpn = hit
        } else {
            let profile = await Self.runningName(home: home)
            result.vpn = profileCache.store(connection, profile: profile, at: result.date)
        }
        var devices = Set<String>()
        for rows in [network.connections, network.finished] {
            for row in rows where row.device.hasPrefix("utun") && row.device != connection.device &&
                row.device != result.scope?.homeDevice && row.pid != http && row.pid != socks {
                devices.insert(row.device)
            }
        }
        result.tunnelNames = tunnelNames.resolve(devices, at: result.date)
        if let frame, network.source == .nettop {
            guard network.listens(pid: http, port: 10820) == previous.http,
                  network.listens(pid: socks, port: 10819) == previous.socks,
                  previous.vpn == result.vpn, previous.counters?.quic?.peer == current?.quic?.peer,
                  previous.counters?.quic?.localPort == current?.quic?.localPort else { throw SourceChanged() }
            guard (0...3).contains(Date().timeIntervalSince(frame.date)) else { throw ReadError.invalidOutput }
            result.counterTime = (result.date, result.instant)
            result.date = frame.date
            result.instant = frame.instant
        }
        result.hosts = hosts
        return result
    }
}

struct ExitCheck: Sendable {
    let time: Date
    let bridgeTested: Bool
    let bridge: String?
    let system: String?
    let bridgeID: Int?
    let httpID: Int?
    let vpn: VPN

    var failed: Bool { bridgeTested && bridge == nil }

    func current(for snapshot: Snapshot) -> Bool {
        bridgeTested == snapshot.ready && bridgeID == snapshot.socksPID && httpID == snapshot.httpPID &&
        vpn == snapshot.vpn &&
        Date().timeIntervalSince(time) < 300
    }

    static func probe(viaBridge: Bool) async -> String? {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 6
        config.timeoutIntervalForResource = 8
        config.waitsForConnectivity = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpShouldSetCookies = false
        config.urlCache = nil
        if viaBridge {
            config.connectionProxyDictionary = [
                "HTTPEnable": 1,
                "HTTPProxy": "127.0.0.1",
                "HTTPPort": 10820,
                "HTTPSEnable": 1,
                "HTTPSProxy": "127.0.0.1",
                "HTTPSPort": 10820,
            ]
        } else {
            config.connectionProxyDictionary = [:]
        }
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: URL(string: "https://www.cloudflare.com/cdn-cgi/trace")!)
        request.timeoutInterval = 8
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode),
              data.count <= 4096 else { return nil }
        let text = String(decoding: data, as: UTF8.self)
        let lines = text.split(whereSeparator: \.isNewline)
        guard let field = lines.first(where: { $0.hasPrefix("ip=") }) else { return nil }
        let ip = String(field.dropFirst(3))
        guard IPv4Address(ip) != nil || IPv6Address(ip) != nil else { return nil }
        let region = lines.first(where: { $0.hasPrefix("loc=") }).map { String($0.dropFirst(4)) } ?? ""
        return region.count == 2 ? "\(region) · \(ip)" : ip
    }

    static func perform(_ state: Snapshot) async -> ExitCheck {
        async let bridge = state.ready ? probe(viaBridge: true) : nil
        async let system = probe(viaBridge: false)
        let responses = await (bridge, system)
        return ExitCheck(time: Date(), bridgeTested: state.ready, bridge: responses.0, system: responses.1,
                         bridgeID: state.socksPID, httpID: state.httpPID, vpn: state.vpn)
    }
}
