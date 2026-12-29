import Darwin

enum IdleProbe {
    // libproc has no byte counters. A live TCP relay requires nettop unless
    // the bridge itself supplies the counters.
    static func unchanged(_ snapshot: Snapshot, counters: ProxyCounters? = nil) -> Bool {
        guard let http = snapshot.httpPID, let socks = snapshot.socksPID,
              counters?.quic?.localPort == snapshot.counters?.quic?.localPort,
              counters?.quic?.peer == snapshot.counters?.quic?.peer,
              snapshot.transport == "QUIC", !snapshot.endpoint.isEmpty else { return false }
        return matches(pid: Int32(http), port: 10820, endpoint: nil, counters: counters)
            && matches(pid: Int32(socks), port: 10819, endpoint: snapshot.endpoint, counters: counters)
    }

    static func descriptors(pid: Int32) -> ArraySlice<proc_fdinfo>? {
        let stride = MemoryLayout<proc_fdinfo>.stride
        var capacity = 64
        while capacity <= 4096 {
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
            let length = fds.withUnsafeMutableBytes {
                Int(proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)))
            }
            guard length > 0, length % stride == 0 else { return nil }
            if length < capacity * stride { return fds.prefix(length / stride) }
            capacity *= 2
        }
        return nil
    }

    private static func matches(pid: Int32, port: UInt16, endpoint: String?, counters: ProxyCounters?) -> Bool {
        guard let fds = descriptors(pid: pid) else { return false }
        var listening = false
        var remote: String?
        for fd in fds where fd.proc_fdtype == PROX_FDTYPE_SOCKET {
            var socket = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.size)
            guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &socket, size) == size else { return false }
            let info = socket.psi
            if info.soi_family != AF_INET && info.soi_family != AF_INET6 { continue }
            guard info.soi_family == AF_INET else { return false }
            if info.soi_protocol == IPPROTO_TCP, info.soi_kind == SOCKINFO_TCP {
                let tcp = info.soi_proto.pri_tcp
                if counters != nil && tcp.tcpsi_state != TSI_S_LISTEN { continue }
                guard !listening, tcp.tcpsi_state == TSI_S_LISTEN,
                      tcp.tcpsi_ini.insi_lport == Int32(port.bigEndian),
                      tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr == UInt32(INADDR_LOOPBACK).bigEndian
                else { return false }
                listening = true
            } else if info.soi_protocol == IPPROTO_UDP, info.soi_kind == SOCKINFO_IN, remote == nil {
                let udp = info.soi_proto.pri_in
                if let quic = counters?.quic, udp.insi_lport == Int32(quic.localPort.bigEndian) {
                    remote = quic.peer
                    continue
                }
                var address = udp.insi_faddr.ina_46.i46a_addr4
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                guard inet_ntop(AF_INET, &address, &buf, socklen_t(buf.count)) != nil else { return false }
                let ip = buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
                remote = "\(ip):\(UInt16(bigEndian: UInt16(truncatingIfNeeded: udp.insi_fport)))"
            } else { return false }
        }
        return listening && remote == endpoint
    }
}
