import Foundation
import Darwin
import os

enum ReverseDNS {
    static func lookup(_ address: String) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(address, nil, &hints, &info) == 0, let info else { return nil }
        defer { freeaddrinfo(info) }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &host, socklen_t(host.count),
                          nil, 0, NI_NAMEREQD) == 0 else { return nil }
        let name = host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        guard name.utf8.count <= 253, name.allSatisfy({ $0.isLetter || $0.isNumber || ".-_".contains($0) })
        else { return nil }
        return name
    }

    static func names(_ addresses: [String]) -> [String: String] {
        let group = DispatchGroup()
        let names = OSAllocatedUnfairLock(initialState: [String: String]())
        var seen = Set<String>()
        for address in addresses where seen.insert(address).inserted {
            DispatchQueue.global(qos: .utility).async(group: group) {
                if let name = lookup(address) { names.withLock { $0[address] = name } }
            }
            if seen.count == 8 { break }
        }
        _ = group.wait(timeout: .now() + 3)
        return names.withLock { $0 }
    }
}
