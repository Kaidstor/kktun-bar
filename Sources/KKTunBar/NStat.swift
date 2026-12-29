import Darwin
import Foundation

// Private XNU wire format (bsd/net/ntstat.h). The kernel may concatenate messages,
// then split one poll into multiple replies with the same context.
enum NStatError: Error { case unavailable, incompatible, incomplete }

struct NStatBatch {
    enum Reply { case more, continuation, complete }

    let allowed: Set<Int>
    private(set) var updates = 0
    private var rows = [UInt64: Connection]()
    private var devices: [UInt32: String]?

    init(allowed: Set<Int>, devices: [UInt32: String]? = nil) {
        self.allowed = allowed
        self.devices = devices
    }

    mutating func receive(_ buffer: UnsafeRawBufferPointer, context: UInt64) throws -> Reply {
        var offset = 0
        var result = Reply.more
        while offset < buffer.count {
            guard buffer.count - offset >= 16 else { throw NStatError.incompatible }
            let length = Int(buffer.loadUnaligned(fromByteOffset: offset + 12, as: UInt16.self))
            guard length >= 16, length <= buffer.count - offset else { throw NStatError.incompatible }
            let msg = UnsafeRawBufferPointer(rebasing: buffer[offset..<(offset + length)])
            let flags = msg.loadUnaligned(fromByteOffset: 14, as: UInt16.self)
            switch msg.loadUnaligned(fromByteOffset: 8, as: UInt32.self) {
            case 0:
                guard msg.loadUnaligned(as: UInt64.self) == context, result == .more else {
                    throw NStatError.incomplete
                }
                result = flags & 2 == 0 ? .complete : .continuation
            case 1: throw NStatError.unavailable
            case 10006: try update(msg, closing: flags & 4 != 0)
            case 10001, 10002: break
            default: throw NStatError.incompatible
            }
            offset += length
        }
        return result
    }

    private mutating func update(_ msg: UnsafeRawBufferPointer, closing: Bool) throws {
        // src_update header, counts and provider occupy 152 bytes. QUIC has a TCP descriptor.
        guard msg.count >= 152 else { throw NStatError.incompatible }
        let kind = msg.loadUnaligned(fromByteOffset: 144, as: UInt32.self)
        guard [2, 3, 4, 5, 8].contains(kind) else { throw NStatError.incompatible }
        let tcp = kind == 2 || kind == 3
        let tcpLayout = tcp || kind == 8
        let d = UnsafeRawBufferPointer(rebasing: msg[152...])
        guard d.count >= (tcpLayout ? 260 : 196) else { throw NStatError.incompatible }
        updates += 1
        let pid = Int(d.loadUnaligned(fromByteOffset: tcpLayout ? 116 : 128, as: UInt32.self))
        guard allowed.contains(pid) else { return }
        let key = msg.loadUnaligned(fromByteOffset: 16, as: UInt64.self)
        guard key != 0, rows.count < 16384 else { throw NStatError.incomplete }
        let nameOffset = tcpLayout ? 196 : 132
        let name = String(decoding: d[nameOffset..<(nameOffset + 64)].prefix { $0 != 0 }, as: UTF8.self)
        let idx = d.loadUnaligned(fromByteOffset: tcpLayout ? 72 : 112, as: UInt32.self)
        let base = tcpLayout ? 124 : 56
        let local = try Self.address(d, base)
        let remote = try Self.address(d, base + 28)
        let state = tcp ? d.loadUnaligned(fromByteOffset: 76, as: UInt32.self) : 0
        let bytes = Bytes(down: msg.loadUnaligned(fromByteOffset: 40, as: Int64.self),
                          up: msg.loadUnaligned(fromByteOffset: 56, as: Int64.self))
        guard bytes.down >= 0, bytes.up >= 0 else { throw NStatError.incompatible }
        let proto = (tcp ? "tcp" : "udp") + (d[base + 1] == AF_INET6 ? "6" : "4")
        // A peer may send its entire response after the client calls shutdown(SHUT_WR).
        let halfClosed = tcp && (state == TSI_S__CLOSE_WAIT || state == TSI_S_FIN_WAIT_1 || state == TSI_S_FIN_WAIT_2)
        let finished = closing || (tcp && !halfClosed && (state == TSI_S_CLOSED || state > TSI_S_ESTABLISHED))
        if finished && !bytes.moving { return }
        // A final event supersedes any live record already seen in this batch.
        if rows[key]?.finished == true && !finished { return }
        rows[key] = Connection(process: name, pid: pid, transport: proto, local: local, remote: remote,
                               device: deviceName(idx), state: state == TSI_S_LISTEN ? "Listen" :
                                   state == TSI_S_ESTABLISHED || halfClosed ? "Established" : "",
                               bytes: bytes, finished: finished)
    }

    private mutating func deviceName(_ index: UInt32) -> String {
        guard index != 0 else { return "" }
        if devices == nil {
            var map = [UInt32: String]()
            if let list = if_nameindex() {
                defer { if_freenameindex(list) }
                var entry = list
                while entry.pointee.if_index != 0, let name = entry.pointee.if_name {
                    map[entry.pointee.if_index] = String(cString: name)
                    entry = entry.advanced(by: 1)
                }
            }
            devices = map
        }
        return devices?[index] ?? ""
    }

    private static func address(_ d: UnsafeRawBufferPointer, _ start: Int) throws -> String {
        let port = UInt16(bigEndian: d.loadUnaligned(fromByteOffset: start + 2, as: UInt16.self))
        let family = Int32(d[start + 1])
        let v6 = family == AF_INET6
        if port == 0 { return v6 ? "*.*" : "*:*" }
        guard family == AF_INET || v6 else { throw NStatError.incompatible }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let address = d.baseAddress!.advanced(by: start + (v6 ? 8 : 4))
        guard inet_ntop(family, address, &buf, socklen_t(buf.count)) != nil else { throw NStatError.incompatible }
        let host = buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        if v6 { return "\(host == "::" ? "*" : host).\(port)" }
        return "\(host == "0.0.0.0" ? "*" : host):\(port)"
    }

    func network(names: [Int: String], includeClosures: Bool, retired: inout Set<UInt64>) -> Network {
        var result = Network(owners: names, source: .nstat)
        var ending = Set<UInt64>()
        for (key, row) in rows {
            if row.finished {
                // TIME_WAIT can appear over several polls before the final close event.
                ending.insert(key)
                if includeClosures && !retired.contains(key) { result.finished.append(row) }
            } else {
                result.connections.append(row)
                result.owners[row.pid] = names[row.pid] ?? row.process
            }
        }
        retired = ending
        return result
    }
}

final class NStatClient {
    private let fd: Int32
    private var context: UInt64 = 0
    private var buffer = [UInt8](repeating: 0, count: 65536)
    private var lastRead: Date?
    private var lastActivity = ContinuousClock.now
    private var retired = Set<UInt64>()

    func isWarm(within timeout: Duration = .seconds(60)) -> Bool {
        lastActivity.duration(to: .now) < timeout
    }

    init() throws {
        let socketFD = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
        guard socketFD >= 0 else { throw NStatError.unavailable }
        fd = socketFD
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw NStatError.unavailable }
        var info = ctl_info()
        let name = Array("com.apple.network.statistics".utf8) + [UInt8(0)]
        withUnsafeMutableBytes(of: &info.ctl_name) { $0.copyBytes(from: name) }
        // CTLIOCGINFO is _IOWR('N', 3, struct ctl_info), unavailable to Swift's importer.
        let lookup = UInt(IOC_INOUT) | UInt(MemoryLayout<ctl_info>.size << 16) | 0x4e03
        guard ioctl(fd, lookup, &info) == 0 else { throw NStatError.unavailable }
        var address = sockaddr_ctl()
        address.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size)
        address.sc_family = UInt8(AF_SYSTEM)
        address.ss_sysaddr = UInt16(AF_SYS_CONTROL)
        address.sc_id = info.ctl_id
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(socketFD, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size))
            }
        }
        var capacity: Int32 = 1 << 20
        guard connected == 0, setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &capacity, 4) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw NStatError.unavailable }
        var discard = NStatBatch(allowed: [])
        for provider: UInt32 in [8, 5, 4, 3, 2] {
            // ADD_ALL_SRCS, large buffers, suppress per-source add notifications.
            try request(1002, payload: [0x2000100000, 0, UInt64(provider), 0, 0], into: &discard)
        }
    }

    deinit { close(fd) }

    private func request(_ type: UInt32, payload: [UInt64], into batch: inout NStatBatch) throws {
        context &+= 1
        let length = (2 + payload.count) * 8
        let flags: UInt64 = type == 1007 ? 3 : 0
        let words = [context, UInt64(type) | UInt64(length) << 32 | flags << 48] + payload
        let deadline = ProcessInfo.processInfo.systemUptime + 0.5
        var resend = true
        for _ in 0..<8192 {
            if resend {
                let sent = words.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
                guard sent == length else { throw NStatError.incomplete }
                resend = false
            }
            let n = try Self.receivePacket(fd: fd, into: &buffer, deadline: deadline)
            let reply = try buffer.withUnsafeBytes {
                try batch.receive(UnsafeRawBufferPointer(rebasing: $0[..<n]), context: context)
            }
            switch reply {
            case .complete: return
            case .continuation: resend = true
            case .more: break
            }
        }
        throw NStatError.incomplete
    }

    static func receivePacket(fd: Int32, into buffer: inout [UInt8], deadline: TimeInterval) throws -> Int {
        try buffer.withUnsafeMutableBytes { ptr in
            // Readiness can change after poll. Every retry shares the original request deadline.
            while ProcessInfo.processInfo.systemUptime < deadline {
                let n = recv(fd, ptr.baseAddress, ptr.count, MSG_DONTWAIT)
                if n >= 0 {
                    guard n >= 16, n < ptr.count else { throw NStatError.incompatible }
                    return n
                }
                let error = errno
                if error == EINTR { continue }
                guard error == EAGAIN || error == EWOULDBLOCK else { throw NStatError.incompatible }

                let remaining = deadline - ProcessInfo.processInfo.systemUptime
                guard remaining > 0 else { break }
                let timeout = Int32(min(ceil(remaining * 1000), Double(Int32.max)))
                var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = poll(&p, 1, timeout)
                if ready < 0 && errno == EINTR { continue }
                guard ready == 1, p.revents & Int16(POLLIN) != 0 else { break }
            }
            throw NStatError.incomplete
        }
    }

    func read(names: [Int: String], http: Int?, socks: Int?, devices: [UInt32: String]? = nil) throws -> Network {
        var batch = NStatBatch(allowed: Set(names.keys).union([http, socks].compactMap { $0 }), devices: devices)
        try request(1007, payload: [.max], into: &batch)
        let now = Date()
        let fresh = lastRead.map { (0...16).contains(now.timeIntervalSince($0)) } ?? false
        let network = batch.network(names: names, includeClosures: fresh, retired: &retired)
        guard batch.updates > 0,
              http == nil || network.listens(pid: http, port: 10820),
              socks == nil || network.listens(pid: socks, port: 10819) else { throw NStatError.incomplete }
        lastRead = now
        lastActivity = .now
        return network
    }
}
