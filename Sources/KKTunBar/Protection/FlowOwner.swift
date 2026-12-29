import Foundation
import Darwin

enum FilterDecision {
    case allow, unknown, block(BlockEvent)
#if APP_STORE
    case observe(FlowEntry)
#endif
}

struct AuditTokenKey: Hashable, Sendable {
    let v0: UInt32
    let v1: UInt32
    let v2: UInt32
    let v3: UInt32
    let v4: UInt32
    let v5: UInt32
    let v6: UInt32
    let v7: UInt32

    init(_ token: audit_token_t) {
        v0 = token.val.0
        v1 = token.val.1
        v2 = token.val.2
        v3 = token.val.3
        v4 = token.val.4
        v5 = token.val.5
        v6 = token.val.6
        v7 = token.val.7
    }
}

struct ResolvedOwner: Sendable {
    let process: String
    let matched: [MatchedRule]
    let candidate: RuleMatch?
}

final class ProcessOwnerCache: @unchecked Sendable {
    private static let ttlNsec: UInt64 = 2_000_000_000
    private static let maxEntries = 1024

    private struct Entry {
        let owner: ResolvedOwner
        let expiresNsec: UInt64
    }

    private let lock = NSLock()
    private var entries = [AuditTokenKey: Entry]()
    private var generation: UInt64 = 0

    func clear() {
        lock.withLock {
            generation &+= 1
            entries.removeAll(keepingCapacity: true)
        }
    }

    func lookup(_ key: AuditTokenKey) -> (owner: ResolvedOwner?, generation: UInt64) {
        let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        return lock.withLock {
            if let entry = entries[key], now < entry.expiresNsec {
                return (entry.owner, generation)
            }
            return (nil, generation)
        }
    }

    func store(_ owner: ResolvedOwner, for key: AuditTokenKey, generation expected: UInt64) {
        let expires = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) &+ Self.ttlNsec
        lock.withLock {
            guard generation == expected else { return }
            if entries.count >= Self.maxEntries {
                let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
                entries = entries.filter { $0.value.expiresNsec > now }
                if entries.count >= Self.maxEntries {
                    entries.removeAll(keepingCapacity: true)
                }
            }
            entries[key] = Entry(owner: owner, expiresNsec: expires)
        }
    }
}

extension BlockPolicy {
    func evaluate(id: UUID, source: Data?, app: Data?, target: () -> SocketTarget,
                  localAddress: @autoclosure () -> String?) -> FilterDecision {
        evaluate(id: id, source: source, app: app, target: target,
                 localIP: localAddress().flatMap(CanonicalIP.init(string:)),
                 ownerCache: nil, interfaceCache: nil)
    }

    func evaluate(id: UUID, source: Data?, app: Data?, target: () -> SocketTarget,
                  localIP: @autoclosure () -> CanonicalIP?,
                  ownerCache: ProcessOwnerCache? = nil,
                  interfaceCache: InterfaceCache? = nil) -> FilterDecision {
        var known = false
        var cachedTarget: SocketTarget?
        var localResolved = false
        var cachedLocal: CanonicalIP?
#if APP_STORE
        var observed: FlowEntry?
#endif
        func resolveTarget() -> SocketTarget {
            if let cachedTarget { return cachedTarget }
            let value = target()
            cachedTarget = value
            return value
        }
        func resolveLocal() -> CanonicalIP? {
            if !localResolved {
                cachedLocal = localIP()
                localResolved = true
            }
            return cachedLocal
        }
        func inspect(_ token: Data) -> FilterDecision? {
            guard token.count == MemoryLayout<audit_token_t>.size else { return nil }
            let rawToken = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
            if audit_token_to_euid(rawToken) != uid { known = true; return nil }
            guard let resolved = FlowOwner.resolve(token: rawToken, policy: self, cache: ownerCache) else { return nil }
            known = true
            guard let candidate = resolved.candidate else { return nil }
            let remote = resolveTarget()
            let rule = match(resolved.matched, destination: remote.address)
            guard let rule else {
#if APP_STORE
                observed = FlowEntry(id: id, group: candidate.group, process: resolved.process, port: remote.port,
                                     route: remote.route(source: resolveLocal(), interfaces: interfaceCache))
#else
                _ = candidate
#endif
                return nil
            }
            if let reason = remote.denial(rule.mode, source: resolveLocal(), interfaces: interfaceCache) {
                return .block(BlockEvent(id: id, time: Date(), group: rule.group, process: resolved.process,
                                         mode: rule.mode, port: remote.port, reason: reason))
            }
#if APP_STORE
            if observed == nil {
                observed = FlowEntry(id: id, group: rule.group, process: resolved.process, port: remote.port,
                                     route: remote.route(source: resolveLocal(), interfaces: interfaceCache))
            }
#endif
            return nil
        }

        // A system daemon may be connecting on behalf of a protected app.
        if let source, let decision = inspect(source) { return decision }
        if let app, app != source, let decision = inspect(app) { return decision }
#if APP_STORE
        if let observed { return .observe(observed) }
#endif
        return known ? .allow : .unknown
    }
}

struct FlowOwner {
    let pid: pid_t
    let parent: pid_t
    let started: UInt64
    let name: String

    static func resolve(token rawToken: audit_token_t, policy: BlockPolicy,
                        cache: ProcessOwnerCache? = nil) -> ResolvedOwner? {
        guard audit_token_to_euid(rawToken) == policy.uid else { return nil }
        let key = AuditTokenKey(rawToken)
        let generation: UInt64
        if let cache {
            let result = cache.lookup(key)
            if let owner = result.owner { return owner }
            generation = result.generation
        } else {
            generation = 0
        }
        var token = rawToken
        guard let names = walk(token: &token, policy: policy) else { return nil }
        let matched = policy.matchedRules(for: names)
        let candidate = policy.match(matched, destination: nil)
        // Confirm the original PID has not been recycled during the ancestry walk.
        if candidate != nil {
            guard verifyAuditToken(&token) else { return nil }
        }
        let resolved = ResolvedOwner(process: names[0], matched: matched, candidate: candidate)
        cache?.store(resolved, for: key, generation: generation)
        return resolved
    }

    static func chain(token data: Data, policy: BlockPolicy) -> [String] {
        guard data.count == MemoryLayout<audit_token_t>.size else { return [] }
        var token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        guard audit_token_to_euid(token) == policy.uid,
              let names = walk(token: &token, policy: policy) else { return [] }
        // Confirm the original PID has not been recycled during the ancestry walk.
        if policy.match(names) != nil, !verifyAuditToken(&token) {
            return []
        }
        return names
    }

    private static func walk(token: inout audit_token_t, policy: BlockPolicy) -> [String]? {
        let pid = audit_token_to_pid(token)
        guard pid > 1, let first = read(pid: pid, policy: policy) else { return nil }
        var names = [first.name]
        var current = first
        if policy.rules.contains(where: { $0.children != .off }) {
            while current.parent > 1, names.count < 64, current.parent != current.pid,
                  let next = read(pid: current.parent, policy: policy), next.started <= current.started {
                names.append(next.name)
                current = next
            }
        }
        return names
    }

    private static func verifyAuditToken(_ token: inout audit_token_t) -> Bool {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = buffer.withUnsafeMutableBytes {
            proc_pidpath_audittoken(&token, $0.baseAddress, UInt32($0.count))
        }
        return length > 0
    }

    private static func read(pid: pid_t, policy: BlockPolicy) -> Self? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              info.pbi_uid == policy.uid, info.pbi_pid == pid else { return nil }
        let raw = withUnsafeBytes(of: &info.pbi_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        let name = ClaudeCode.resolve(raw, versions: policy.versions) { ProcessImage.executable(pid: pid) }
        return Self(pid: pid, parent: pid_t(info.pbi_ppid),
                    started: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec, name: name)
    }
}
