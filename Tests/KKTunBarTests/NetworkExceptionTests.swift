import Foundation
import Testing
@testable import KKTunBar

@Test func excludesOnlyTheRequestedDestinationAndGroup() throws {
    let list = ["192.168.1.0/24", "100.64.42.8", "fd12:3456::/48", "2001:db8:0:1:8000::/65"]
    let group = WatchGroup(name: "Probe", processes: ["probe"])
    let rule = try BlockChange(group: group.name, mode: .bridge, allowedIPs: list).updating([], groups: [group])
    var policy = BlockPolicy(uid: geteuid(), versions: "", rules: rule)
    for ip in ["192.168.1.2", "::ffff:192.168.1.255", "100.64.42.8", "fd12:3456::1", "2001:db8:0:1:ffff::1"] {
        let remote = try #require(SocketTarget.canonical(ip))
        #expect(policy.match(["child", "probe"], destination: remote) == nil)
    }
    for ip in ["192.168.2.1", "100.64.42.9", "8.8.8.8", "fd12:3457::1", "2001:db8:0:1:7fff::1"] {
        let remote = try #require(SocketTarget.canonical(ip))
        #expect(policy.match(["child", "probe"], destination: remote)?.mode == .bridge)
    }
    policy.rules.append(BlockRule(group: "Child", processes: ["child"], mode: .noDirect))
    let permitted = try #require(SocketTarget.canonical("100.64.42.8"))
    #expect(policy.match(["child", "probe"], destination: permitted)?.group == "Child")
    #expect(policy.match(["probe"], destination: nil)?.mode == .bridge)
}

@Test func localRangesOptInAndDoNotIncludePublicOrCarrierSpace() throws {
    let req = try BlockCommand.parse(["set", "Probe", "bridge-only", "--allow-local", "on", "--allow-ip", "100.64.42.8"])
    guard case .set(let change) = req else { throw BarError("Неверная команда") }
    let rules = try change.updating([], groups: [WatchGroup(name: "Probe", processes: ["probe"])])
    let rule = try #require(rules.first)
    for ip in ["10.0.0.2", "172.16.0.1", "172.31.255.255", "192.168.1.54", "169.254.255.1", "::1", "fd12::1", "fe80::a", "100.64.42.8"] {
        let host = try #require(SocketTarget.canonical(ip))
        #expect(rule.permits(host))
        #expect(!BlockRule(group: "Probe", processes: ["probe"], mode: .bridge).permits(host))
    }
    for ip in ["172.32.0.0", "172.15.255.255", "100.64.42.9", "100.64.0.1", "fec0::a", "2001:db8::1"] {
        let host = try #require(SocketTarget.canonical(ip))
        #expect(!rule.permits(host))
    }
    for bad in ["localhost", "1.1.1.1:443", "::/0", "0.0.0.0/0", "1.1.1.1/32/4", "10.1.1.7/8", "192.168.0.0/33", "fc00::/129", "1.1.1.1/"] {
        #expect(IPNetwork(bad) == nil)
    }
}

@Test func legacyProviderCanDecodeNewMonitoringRuleAsInactive() throws {
    let json = #"{"group":"curl","processes":["curl"],"mode":"off","observe":true,"children":"inherit","exceptions":[]}"#
    let rule = try JSONDecoder().decode(BlockRule.self, from: Data(json.utf8))
    #expect(rule.effectiveMode(chain: ["curl"]) == .off)
    let old = #"{"group":"curl","processes":["curl"],"mode":"bridge-only","children":"inherit","exceptions":[]}"#
    let active = try JSONDecoder().decode(BlockRule.self, from: Data(old.utf8))
    #expect(active.effectiveMode(chain: ["curl"]) == .bridge)
    #expect(active.allowLocal == nil && active.allowedIPs == nil)
}

@Test func compiledNetworksHandleBoundaryMasksAndCodableRoundTrip() throws {
    let cidrs = ["10.0.0.1/32", "::ffff:192.168.5.0/120", "2001:db8::/64", "2001:db8:1::1/128"]
    let rule = BlockRule(group: "Net", processes: ["curl"], mode: .bridge, allowedIPs: cidrs)
    let encoded = try JSONEncoder().encode(rule)
    let decoded = try JSONDecoder().decode(BlockRule.self, from: encoded)
    #expect(decoded == rule)
    for ip in ["10.0.0.1", "192.168.5.42", "::ffff:192.168.5.99", "2001:db8::ffff", "2001:db8:1::1"] {
        let addr = try #require(CanonicalIP(string: ip))
        #expect(decoded.permits(addr))
    }
    for ip in ["10.0.0.2", "192.168.6.1", "2001:db8:1::2", "2001:db9::1"] {
        let addr = try #require(CanonicalIP(string: ip))
        #expect(!decoded.permits(addr))
    }
    let highV4 = try #require(IPNetwork("128.0.0.0/1"))
    let highV6 = try #require(IPNetwork("8000::/1"))
    #expect(highV4.includes(try #require(CanonicalIP(string: "203.0.113.1"))))
    #expect(!highV4.includes(try #require(CanonicalIP(string: "127.255.255.255"))))
    #expect(highV6.includes(try #require(CanonicalIP(string: "ffff::1"))))
    #expect(!highV6.includes(try #require(CanonicalIP(string: "7fff::1"))))
}
