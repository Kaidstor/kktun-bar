import Foundation
import Network
import NetworkExtension

final class FilterState: NSObject, NSXPCListenerDelegate, FilterReporting, @unchecked Sendable {
    static let shared = FilterState()
    private let lock = NSLock()
    private let ownerCache = ProcessOwnerCache()
    private let interfaceCache = InterfaceCache()
    private var ready = false
    private var policy: BlockPolicy?
    private var events = [BlockEvent]()
    private var unidentified = 0
#if APP_STORE
    private var journal = FlowJournal()
#endif

    func set(_ new: BlockPolicy?) {
        let changed = lock.withLock { () -> Bool in
            let changed = policy != new
            if policy?.uid != new?.uid { events.removeAll(); unidentified = 0 }
#if APP_STORE
            if changed { journal = FlowJournal() }
#endif
            policy = new
            if new == nil { ready = false }
            return changed
        }
        if changed { ownerCache.clear() }
    }

    func invalidateInterfaces() {
        interfaceCache.invalidate()
    }

    func didStart() { lock.withLock { ready = policy != nil } }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard lock.withLock({ policy?.uid == connection.effectiveUserIdentifier }) else { return false }
        connection.setCodeSigningRequirement(FilterID.requirement(FilterID.host))
        connection.exportedInterface = NSXPCInterface(with: FilterReporting.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func snapshot(reply: @escaping (Data?) -> Void) {
        let uid = NSXPCConnection.current()?.effectiveUserIdentifier
        let receipt = lock.withLock { () -> FilterReceipt? in
            guard ready, let policy, uid == policy.uid else { return nil }
#if APP_STORE
            return FilterReceipt(policy: policy, events: events, unidentified: unidentified, flows: journal.entries)
#else
            return FilterReceipt(policy: policy, events: events, unidentified: unidentified)
#endif
        }
        reply(receipt.flatMap { try? JSONEncoder().encode($0) })
    }

    func verdict(_ flow: NEFilterSocketFlow) -> NEFilterNewFlowVerdict {
        guard let current = lock.withLock({ policy }) else { return .allow() }
        let decision = current.evaluate(
            id: flow.identifier, source: flow.sourceProcessAuditToken, app: flow.sourceAppAuditToken,
            target: {
                let remote = Self.endpoint(flow, remote: true)
                let tcp = flow.socketProtocol == IPPROTO_TCP || (flow.socketProtocol == 0 && flow.socketType == SOCK_STREAM)
                return SocketTarget(address: remote?.0, port: remote?.1, tcp: tcp)
            },
            localIP: Self.ip(flow, remote: false),
            ownerCache: ownerCache,
            interfaceCache: interfaceCache
        )
        switch decision {
#if APP_STORE
        case .observe(let entry):
            lock.withLock {
                if policy == current { journal.insert(entry) }
            }
            let allow = NEFilterNewFlowVerdict.allow()
            allow.shouldReport = true
            allow.statisticsReportFrequency = .low
            return allow
#endif
        case .allow: return .allow()
        case .unknown:
            lock.withLock { unidentified += 1 }
            return .allow()
        case .block(let event):
            lock.withLock {
                if policy?.uid == current.uid {
                    if events.count == 64 { events.removeFirst() }
                    events.append(event)
                }
            }
            return .drop()
        }
    }

#if APP_STORE
    func update(_ report: NEFilterReport) {
        guard let socket = report.flow as? NEFilterSocketFlow,
              report.event == .statistics || report.event == .flowClosed else { return }
        let id = socket.identifier
        guard lock.withLock({ journal.contains(id) }) else { return }
        let remote = Self.endpoint(socket, remote: true)
        let target = SocketTarget(address: remote?.0, port: remote?.1, tcp: socket.socketProtocol == IPPROTO_TCP)
        let route = target.route(source: Self.ip(socket, remote: false), interfaces: interfaceCache)
        lock.withLock {
            journal.update(id, route: route, inbound: UInt64(report.bytesInboundCount),
                           outbound: UInt64(report.bytesOutboundCount), closed: report.event == .flowClosed)
        }
    }
#endif

    private static func ip(_ socket: NEFilterSocketFlow, remote: Bool) -> CanonicalIP? {
        let endpoint = remote ? socket.remoteFlowEndpoint : socket.localFlowEndpoint
        guard case .hostPort(let host, _) = endpoint else { return nil }
        switch host {
        case .ipv4(let ip): return CanonicalIP(ip)
        case .ipv6(let ip): return CanonicalIP(ip)
        default: return nil
        }
    }

    private static func endpoint(_ socket: NEFilterSocketFlow, remote: Bool) -> (CanonicalIP, Int)? {
        let endpoint = remote ? socket.remoteFlowEndpoint : socket.localFlowEndpoint
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        switch host {
        case .ipv4(let ip): return (CanonicalIP(ip), Int(port.rawValue))
        case .ipv6(let ip): return (CanonicalIP(ip), Int(port.rawValue))
        default: return nil
        }
    }
}

final class FilterProvider: NEFilterDataProvider {
    private static func policy(_ config: NEFilterProviderConfiguration) -> BlockPolicy? {
        guard let data = config.vendorConfiguration?[FilterID.policyKey] as? Data,
              let policy = try? JSONDecoder().decode(BlockPolicy.self, from: data),
              policy.uid > 0, !policy.rules.isEmpty else { return nil }
        return policy
    }

    private var observation: NSKeyValueObservation?
    private var pathMonitor: NWPathMonitor?

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        // A failed provider start can stall unrelated connections while macOS retries.
        // Stay in pass-through mode with no receipt so the host can roll back.
        guard let policy = Self.policy(filterConfiguration) else {
            FilterState.shared.set(nil)
            completionHandler(nil)
            return
        }
        // Wildcard rules skip loopback. A strict group must also reject other local proxies.
        let loopbacks: [(String, Int)] = [("127.0.0.1", 8), ("::1", 128)]
        let rules = loopbacks.map { host, prefix in
            let network = NENetworkRule(destinationNetworkEndpoint: .hostPort(host: .init(host), port: .any),
                                        prefix: prefix, protocol: .any)
            return NEFilterRule(networkRule: network, action: .filterData)
        }
        FilterState.shared.set(policy)
        FilterState.shared.invalidateInterfaces()
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { _ in FilterState.shared.invalidateInterfaces() }
        monitor.start(queue: DispatchQueue(label: "ru.kaidstor.kktun-bar.filter.path", qos: .utility))
        pathMonitor = monitor
        observation = observe(\.filterConfiguration, options: [.new]) { provider, _ in
            if let next = FilterProvider.policy(provider.filterConfiguration) { FilterState.shared.set(next) }
        }
        // NE's one-shot completion is not annotated Sendable in the SDK.
        nonisolated(unsafe) let finish = completionHandler
        apply(NEFilterSettings(rules: rules, defaultAction: .filterData)) { error in
            if error == nil { FilterState.shared.didStart() }
            else { FilterState.shared.set(nil) }
            finish(nil)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        observation = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        FilterState.shared.set(nil)
        FilterState.shared.invalidateInterfaces()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard flow.direction == .outbound, let socket = flow as? NEFilterSocketFlow else { return .allow() }
        return FilterState.shared.verdict(socket)
    }
#if APP_STORE
    override func handle(_ report: NEFilterReport) { FilterState.shared.update(report) }
#endif
}
