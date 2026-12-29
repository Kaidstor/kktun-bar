import Foundation
import Darwin
import Testing
@testable import KKTunBar

private let rule = BlockRule(group: "Gemini", processes: ["agy"], mode: .bridge,
                             children: .noDirect, exceptions: ["git"])

private func policy(_ rules: [BlockRule]) -> BlockPolicy {
    BlockPolicy(uid: geteuid(), versions: ClaudeCode.versions, rules: rules)
}

@Test func bridgeOnlyDoesNotTrustLookalikeAddressesOrLoopbackServices() {
    for ip in ["127.0.0.1", "::ffff:127.0.0.1"] {
        for port in [10819, 10820] {
            #expect(SocketTarget(host: ip, port: port, tcp: true).denial(.bridge, source: nil) == nil)
            #expect(SocketTarget(host: ip, port: port, tcp: false).denial(.bridge, source: nil) == .notBridge)
        }
    }
    for ip in ["127.0.0.2", "::1", "localhost", "127.0.0.1.test", "1.1.1.1", "10.0.0.1", "::", nil] {
        #expect(SocketTarget(host: ip, port: 10820, tcp: true).denial(.bridge, source: nil) != nil)
    }
    #expect(SocketTarget(host: "127.0.0.1", port: 10821, tcp: true).denial(.bridge, source: nil) == .notBridge)
}

@Test func noDirectRequiresPositiveTunnelEvidenceForAllExternalSockets() {
    for host in ["1.1.1.1", "192.168.1.1", "2606:4700:4700::1111", "::ffff:10.1.2.3"] {
        let target = SocketTarget(host: host, port: 443, tcp: false)
        #expect(target.denial(.noDirect, source: nil) == .missingSource)
        #expect(target.denial(.noDirect, source: "0.0.0.0") == .unboundSource)
        #expect(target.denial(.noDirect, source: "::") == .unboundSource)
        #expect(target.denial(.noDirect, source: "127.0.0.1") == .outsideTunnel)
    }
    for host in ["::1", "::ffff:127.0.0.5", "127.0.0.2"] {
        #expect(SocketTarget(host: host, port: 22, tcp: true).denial(.noDirect, source: nil) == nil)
    }
    let unknown = SocketTarget(host: nil, port: nil, tcp: true)
    #expect(unknown.denial(.noDirect, source: nil) == .unknownTarget)
    #expect(unknown.denial(.off, source: nil) == nil)
}

@Test func sharedOrInactiveTunnelAddressCannotProveVPNRoute() throws {
    let source = try #require(SocketTarget.canonical("192.0.2.1"))
    var ip = sockaddr_in()
    ip.sin_family = sa_family_t(AF_INET)
    ip.sin_addr.s_addr = inet_addr("192.0.2.1")
    let tunnel = strdup("utun7")
    let physical = strdup("en0")
    defer { free(tunnel); free(physical) }
    withUnsafeMutablePointer(to: &ip) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
            var vpn = ifaddrs()
            vpn.ifa_name = tunnel
            vpn.ifa_addr = address
            #expect(SocketTarget.tunnelDenial(source, interfaces: &vpn) == .unmappedSource)
            vpn.ifa_flags = UInt32(IFF_UP)
            #expect(SocketTarget.tunnelDenial(source, interfaces: &vpn) == nil)
            var lan = vpn
            lan.ifa_name = physical
            withUnsafeMutablePointer(to: &lan) { other in
                vpn.ifa_next = other
                #expect(SocketTarget.tunnelDenial(source, interfaces: &vpn) == .outsideTunnel)
            }
        }
    }
}

@Test func exceptionsAreScopedAndStrongestIndependentRuleWins() {
    let a = policy([rule])
    #expect(a.match(["ssh", "git", "agy"]) == nil)
    #expect(a.match(["ssh", "agy"])?.mode == .noDirect)
    #expect(a.match(["git", "agy"]) == nil)
    #expect(a.match(["agy", "git", "agy"])?.mode == .bridge)
    #expect(a.match(["git", "ssh"]) == nil)
    let other = BlockRule(group: "Shell", processes: ["ssh"], mode: .bridge)
    for rules in [[rule, other], [other, rule]] {
        #expect(policy(rules).match(["ssh", "git", "agy"])?.group == "Shell")
        #expect(policy(rules).match(["ssh", "agy"])?.mode == .bridge)
    }
}

@Test func disabledMonitoringAndChildrenExceptionsCannotImplicitlyChangeProtection() throws {
    let watching = WatchGroup(name: "Gemini", processes: ["agy"], auditChildren: .directOnly, ignoreChildProcesses: ["git"])
    let command = try ControlRequest(args: ["protection", "set", "gemini", "bridge-only"]).command()
    guard case .protection(.set(let change)) = command else { throw BarError("Неверная команда") }
    let rules = try change.updating([], groups: [watching])
    #expect(policy(rules).match(["git", "agy"])?.mode == .bridge)
    #expect(try BlockChange(group: "Gemini", mode: .off).updating(rules, groups: []).isEmpty)
    var disabled = watching
    disabled.enabled = false
    #expect(throws: BarError.self) { try change.updating([], groups: [disabled]) }
    #expect(throws: BarError.self) {
        try BlockChange(group: "Gemini", mode: .bridge, exceptions: ["agy"]).updating([], groups: [watching])
    }
    for args in [["set", "Gemini", "no-direct", "--children", "other"],
                 ["set", "Gemini", "off", "--children", "off"],
                 ["set", "Gemini", "bridge"], ["set", "Gemini", "no-direct", "--except"], ["disable", "Claude"]] {
        #expect(throws: BarError.self) { try BlockCommand.parse(args) }
    }
}

@Test func providerReceiptMustMatchUserAndRulesAndBeLive() {
    let desired = policy([rule])
    let previous = policy([])
    let event = BlockEvent(id: UUID(), time: Date(), group: "Gemini", process: "agy", mode: .bridge, port: 443)
    let receipt = FilterReceipt(policy: desired, events: [event], unidentified: 0)
    #expect(BlockStatus.verify(desired, receipt: nil).state == .unconfirmed)
    #expect(BlockStatus.verify(previous, receipt: receipt).state == .unconfirmed)
    let other = BlockPolicy(uid: geteuid() + 1, versions: desired.versions, rules: desired.rules)
    #expect(BlockStatus.verify(other, receipt: receipt).state == .unconfirmed)
    let status = BlockStatus.verify(desired, receipt: receipt)
    #expect(status.state == .active && status.report().events == nil)
    #expect(status.report(history: true).events?.first?.id == event.id)
}

@Test func processAttributionUsesRealKernelAuditTokenAndRejectsOtherUID() throws {
    var token = audit_token_t()
    var length = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / 4)
    let rc = withUnsafeMutablePointer(to: &token) { ptr in
        ptr.withMemoryRebound(to: integer_t.self, capacity: Int(length)) {
            task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &length)
        }
    }
    try #require(rc == KERN_SUCCESS)
    let data = withUnsafeBytes(of: token) { Data($0) }
    let current = try #require(FlowOwner.chain(token: data, policy: policy([])).first)
    let enforcing = policy([BlockRule(group: "Runner", processes: [current], mode: .bridge)])
    let chain = FlowOwner.chain(token: data, policy: enforcing)
    #expect(enforcing.match(chain)?.mode == .bridge)
    let remote = SocketTarget(host: "1.1.1.1", port: 443, tcp: true)
    let bridge = SocketTarget(host: "127.0.0.1", port: 10820, tcp: true)
    let id = UUID()
    guard case .block(let event) = enforcing.evaluate(id: id, source: nil, app: data, target: { remote }, localAddress: nil),
          case .allow = enforcing.evaluate(id: id, source: data, app: data, target: { bridge }, localAddress: nil),
          case .allow = policy([]).evaluate(id: id, source: data, app: nil, target: { remote }, localAddress: nil),
          case .unknown = enforcing.evaluate(id: id, source: nil, app: nil, target: { remote }, localAddress: nil)
    else { throw BarError("Неверное решение для реального процесса") }
    #expect(event.id == id && event.process == current && event.group == "Runner" && event.port == 443)
    #expect(event.reason == .notBridge)
    let foreign = BlockPolicy(uid: geteuid() + 1, versions: enforcing.versions, rules: enforcing.rules)
    #expect(FlowOwner.chain(token: data, policy: foreign).isEmpty)
    #expect(FlowOwner.chain(token: Data(data.dropLast()), policy: enforcing).isEmpty)
}

@Test func processOwnerCacheSeparatesPidVersionsAndClearsOnPolicyChange() throws {
    var token = audit_token_t()
    var length = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / 4)
    let rc = withUnsafeMutablePointer(to: &token) { ptr in
        ptr.withMemoryRebound(to: integer_t.self, capacity: Int(length)) {
            task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &length)
        }
    }
    try #require(rc == KERN_SUCCESS)
    let cache = ProcessOwnerCache()
    let key1 = AuditTokenKey(token)
    var recycled = token
    recycled.val.7 &+= 1
    let key2 = AuditTokenKey(recycled)
    #expect(key1 != key2)

    let current = try #require(FlowOwner.resolve(token: token, policy: policy([]), cache: cache)?.process)
    let enforcing = policy([BlockRule(group: "Runner", processes: [current], mode: .bridge)])
    // Without clearing, stale entry would still be returned for key1, whereas key2 must miss.
    #expect(cache.lookup(key1).owner?.process == current)
    #expect(cache.lookup(key2).owner == nil)
    cache.clear()
    #expect(cache.lookup(key1).owner == nil)

    let resolved = try #require(FlowOwner.resolve(token: token, policy: enforcing, cache: cache))
    #expect(resolved.process == current && resolved.candidate?.mode == .bridge && resolved.matched.count == 1)
    #expect(cache.lookup(key1).owner?.candidate?.mode == .bridge)
}
