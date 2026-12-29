import Foundation
import Darwin
import Network

enum CanonicalIP: Hashable, Sendable {
    case v4(UInt32)
    case v6(UInt64, UInt64)

    init(_ v4: IPv4Address) {
        self = .v4(Self.loadUInt32(v4.rawValue))
    }

    init(_ v6: IPv6Address) {
        let (hi, lo) = Self.loadUInt128(v6.rawValue)
        self = Self.normalizeV6(hi: hi, lo: lo)
    }

    init?(string host: String) {
        if let v4 = IPv4Address(host) {
            self.init(v4)
            return
        }
        guard let v6 = IPv6Address(host) else { return nil }
        self.init(v6)
    }

    init?(sockaddr sa: UnsafePointer<sockaddr>) {
        switch Int32(sa.pointee.sa_family) {
        case AF_INET:
            let sAddr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            self = .v4(UInt32(bigEndian: sAddr))
        case AF_INET6:
            var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            let (hi, lo) = withUnsafeBytes(of: &addr) { raw in
                (UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self)),
                 UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)))
            }
            self = Self.normalizeV6(hi: hi, lo: lo)
        default:
            return nil
        }
    }

    init?(exactBytes data: Data) {
        switch data.count {
        case 4:
            self = .v4(Self.loadUInt32(data))
        case 16:
            let (hi, lo) = Self.loadUInt128(data)
            self = .v6(hi, lo)
        default:
            return nil
        }
    }

    var data: Data {
        switch self {
        case .v4(let value):
            var be = value.bigEndian
            return withUnsafeBytes(of: &be) { Data($0) }
        case .v6(let hi, let lo):
            var pair = (hi.bigEndian, lo.bigEndian)
            return withUnsafeBytes(of: &pair) { Data($0) }
        }
    }

    var isZero: Bool {
        switch self {
        case .v4(let value): value == 0
        case .v6(let hi, let lo): hi == 0 && lo == 0
        }
    }

    var isLoopback: Bool {
        switch self {
        case .v4(let value): (value >> 24) == 127
        case .v6(let hi, let lo): hi == 0 && lo == 1
        }
    }

    var isBridgeLoopback: Bool {
        if case .v4(0x7f00_0001) = self { return true }
        return false
    }

    private static func normalizeV6(hi: UInt64, lo: UInt64) -> Self {
        if hi == 0 && (lo >> 32) == 0xffff {
            return .v4(UInt32(truncatingIfNeeded: lo))
        }
        return .v6(hi, lo)
    }

    fileprivate static func loadUInt32(_ data: Data) -> UInt32 {
        data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self)) }
    }

    fileprivate static func loadUInt128(_ data: Data) -> (UInt64, UInt64) {
        data.withUnsafeBytes { raw in
            (UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self)),
             UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)))
        }
    }
}

struct IPNetwork: Hashable, Sendable {
    private enum Storage: Hashable, Sendable {
        case v4(net: UInt32, mask: UInt32)
        case v6(hiNet: UInt64, loNet: UInt64, hiMask: UInt64, loMask: UInt64)
    }

    private let storage: Storage
    static let local = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                        "::1", "fc00::/7", "fe80::/10"].compactMap(Self.init)

    init?(_ raw: String) {
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), !parts[0].isEmpty,
              parts[0].utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) ||
                                        (97...102).contains($0) || $0 == 46 || $0 == 58 }) else { return nil }
        let host = String(parts[0])
        let isV6 = host.contains(":")
        let width = isV6 ? 128 : 32
        var n = width
        if parts.count == 2 {
            guard let length = Int(parts[1]), String(length) == parts[1], length > 0, length <= width else { return nil }
            n = length
        }
        if !isV6 {
            var addr = in_addr()
            guard inet_pton(AF_INET, host, &addr) == 1 else { return nil }
            let value = UInt32(bigEndian: addr.s_addr)
            guard value != 0 else { return nil }
            let mask: UInt32 = ~UInt32(0) << (32 - n)
            // Reject accidental broadening such as 192.168.1.15/16.
            guard (value & ~mask) == 0 else { return nil }
            storage = .v4(net: value, mask: mask)
        } else {
            var addr = in6_addr()
            guard inet_pton(AF_INET6, host, &addr) == 1 else { return nil }
            let (hi, lo) = withUnsafeBytes(of: &addr) { raw in
                (UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self)),
                 UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)))
            }
            if hi == 0 && (lo >> 32) == 0xffff {
                guard n > 96 else { return nil }
                let value = UInt32(truncatingIfNeeded: lo)
                guard value != 0 else { return nil }
                let v4Bits = n - 96
                let mask: UInt32 = ~UInt32(0) << (32 - v4Bits)
                guard (value & ~mask) == 0 else { return nil }
                storage = .v4(net: value, mask: mask)
            } else {
                guard hi != 0 || lo != 0 else { return nil }
                let hiMask: UInt64 = n >= 64 ? ~UInt64(0) : (~UInt64(0) << (64 - n))
                let loMask: UInt64 = n <= 64 ? 0 : (~UInt64(0) << (128 - n))
                guard (hi & ~hiMask) == 0 && (lo & ~loMask) == 0 else { return nil }
                storage = .v6(hiNet: hi, loNet: lo, hiMask: hiMask, loMask: loMask)
            }
        }
    }

    func includes(_ ip: CanonicalIP) -> Bool {
        switch (storage, ip) {
        case (.v4(let net, let mask), .v4(let addr)):
            return (addr & mask) == net
        case (.v6(let hiNet, let loNet, let hiMask, let loMask), .v6(let hi, let lo)):
            return (hi & hiMask) == hiNet && (lo & loMask) == loNet
        default:
            return false
        }
    }

    func includes(_ value: Data) -> Bool {
        guard let ip = CanonicalIP(exactBytes: value) else { return false }
        return includes(ip)
    }
}
