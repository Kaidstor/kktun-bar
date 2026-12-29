import Foundation
import Darwin
import Network

enum AuditDestination {
    static func ip(_ raw: String) -> String? {
        guard raw.utf8.count <= 45, raw.allSatisfy({ $0.isHexDigit || $0 == "." || $0 == ":" }),
              let value = CanonicalIP(string: raw) else { return nil }
        switch value {
        case .v4: return IPv4Address(value.data)?.debugDescription
        case .v6: return IPv6Address(value.data)?.debugDescription
        }
    }

    static func domain(_ raw: String) -> String? {
        let name = raw.hasSuffix(".") ? String(raw.dropLast()) : raw
        guard !name.isEmpty, name.utf8.count <= 1024,
              name.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "." }),
              let ascii = URL(string: "https://" + name)?.host?.lowercased(), ascii.utf8.count <= 253 else { return nil }
        let parts = ascii.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2, parts.last?.contains(where: \.isLetter) == true,
              parts.allSatisfy({ (1...63).contains($0.utf8.count) && !$0.hasPrefix("-") && !$0.hasSuffix("-") &&
                  $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") } }) else { return nil }
        return ascii
    }

    static func resolve(_ domain: String) -> Set<String> {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var head: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(domain + ".", nil, &hints, &head) == 0, let head else { return [] }
        defer { freeaddrinfo(head) }
        var addresses = Set<String>()
        var entry: UnsafeMutablePointer<addrinfo>? = head
        while let current = entry {
            let value = current.pointee
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(value.ai_addr, value.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
               let address = host.withUnsafeBufferPointer({ ip(String(cString: $0.baseAddress!)) }) {
                addresses.insert(address)
            }
            entry = value.ai_next
        }
        return addresses
    }
}

@MainActor
final class AuditDNS {
    private let queue: OperationQueue = {
        let queue = OperationQueue()
        queue.qualityOfService = .utility
        queue.maxConcurrentOperationCount = 2
        return queue
    }()
    private var pending = [String: BlockOperation]()
    private var expires = [String: Date]()
    private var answers = [String: Set<String>]()

    func refresh(_ domains: Set<String>, now: Date = Date(), update: @escaping @MainActor ([String: Set<String>]) -> Void) {
        for name in pending.keys where !domains.contains(name) {
            pending.removeValue(forKey: name)?.cancel()
        }
        for (name, expiry) in expires where !domains.contains(name) || expiry <= now {
            expires.removeValue(forKey: name)
            answers.removeValue(forKey: name)
        }
        update(answers)
        for name in domains where pending[name] == nil {
            // Start the replacement before expiry to avoid a flash of alerts on every refresh.
            if let expiry = expires[name], expiry.timeIntervalSince(now) > 10 { continue }
            let job = BlockOperation()
            pending[name] = job
            job.addExecutionBlock { [weak self, weak job] in
                let addresses = AuditDestination.resolve(name)
                Task { @MainActor [weak self, weak job] in
                    guard let self, let job, self.pending[name] === job else { return }
                    self.pending[name] = nil
                    self.expires[name] = Date().addingTimeInterval(addresses.isEmpty ? 60 : 300)
                    self.answers[name] = addresses
                    update(self.answers)
                }
            }
            queue.addOperation(job)
        }
    }
}
