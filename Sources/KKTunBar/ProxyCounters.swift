import Darwin
import Foundation

struct ProxyCounters: Decodable, Sendable {
    struct Socks: Decodable, Sendable {
        let accepted: Int
        let active: Int
        let uploadBytes: Int64
        let downloadBytes: Int64
    }

    struct Quic: Decodable, Sendable {
        let peer: String
        let localPort: UInt16
        let uploadBytes: Int64
        let downloadBytes: Int64
        var bytes: Bytes { Bytes(down: downloadBytes, up: uploadBytes) }
    }

    let version: Int
    let pid: Int
    let startedAtMs: Int64
    let socks: Socks
    var quic: Quic?
    var bytes: Bytes { Bytes(down: socks.downloadBytes, up: socks.uploadBytes) }

    static func decode(_ data: Data, pid: Int) -> Self? {
        guard let value = try? JSONDecoder().decode(Self.self, from: data),
              value.version == 1, value.pid == pid, value.startedAtMs > 0,
              value.socks.active >= 0, value.socks.accepted >= value.socks.active,
              value.socks.downloadBytes >= 0, value.socks.uploadBytes >= 0 else { return nil }
        if let quic = value.quic {
            guard quic.localPort > 0, !quic.peer.isEmpty, quic.peer.utf8.count <= 80,
                  quic.uploadBytes >= 0, quic.downloadBytes >= 0 else { return nil }
        }
        return value
    }

    static func read(path: String, pid: Int, whileWaiting: () -> Void = {}) -> Self? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let name = Array(path.utf8) + [UInt8(0)]
        guard name.count <= MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: name) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return nil }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 || errno == EINPROGRESS else { return nil }
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        whileWaiting()
        let deadline = ProcessInfo.processInfo.systemUptime + 0.15
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 1024)
        while data.count < 4096 {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            guard remaining > 0, Darwin.poll(&event, 1, Int32(remaining * 1000)) == 1 else { return nil }
            let n = recv(fd, &buf, buf.count, 0)
            guard n > 0, data.count + n <= 4096 else { return nil }
            data.append(contentsOf: buf.prefix(n))
            if data.last == 10 { return decode(data, pid: pid) }
        }
        return nil
    }
}
