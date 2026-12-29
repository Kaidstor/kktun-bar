import Darwin
import Foundation

struct AuditProcess: Sendable {
    let name: String
    let parent: Int
    let started: Int64
}

struct AuditOwner: Sendable {
    struct Root: Hashable {
        let group: String
        let pid: Int
        let started: Int64
    }

    let group: String
    let root: String
    let rootPID: Int
    let rootStarted: Int64
    let started: Int64
    var childNames: [String] = []

    var identity: Root { Root(group: group, pid: rootPID, started: rootStarted) }
}

struct AuditScope: Sendable {
    var owners: [Int: [AuditOwner]] = [:]
    var names = [Int: String]()
    var threads: [Int: T3Thread] = [:]
    var homeDevice: String?
    var hostnames: [String: String] = [:]
    var homeHosts: [String: String] = [:]
    var error: String?

    static func tree(_ processes: [Int: AuditProcess], groups: [WatchGroup]) -> [Int: [AuditOwner]] {
        var roots = [String: [String]]()
        for group in groups where group.enabled {
            for name in group.processes { roots[name, default: []].append(group.name) }
        }
        var children = [Int: [Int]]()
        for (pid, item) in processes {
            children[item.parent, default: []].append(pid)
        }
        var result = [Int: [AuditOwner]]()
        for (pid, process) in processes {
            guard let names = roots[process.name] else { continue }
            for group in names {
                var pending: [(Int, [String])] = [(pid, [])]
                var visited = Set<Int>()
                while let (current, ancestors) = pending.popLast() {
                    guard visited.insert(current).inserted, let child = processes[current],
                          child.started >= process.started else { continue }
                    // When a helper also matches this group, attribute it to its nearest matching root once.
                    if current != pid, roots[child.name]?.contains(group) == true { continue }
                    let path = current == pid ? [] : ancestors + [child.name]
                    result[current, default: []].append(AuditOwner(group: group, root: process.name,
                                                                  rootPID: pid, rootStarted: process.started,
                                                                  started: child.started, childNames: path))
                    for descendant in children[current] ?? [] { pending.append((descendant, path)) }
                }
            }
        }
        return result
    }

    static func runningProcesses(at date: Date, detectClaude: Bool, capacity: inout Int) throws -> [Int: AuditProcess] {
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_UID, Int32(geteuid())]
        let stride = MemoryLayout<kinfo_proc>.stride
        func read(_ count: Int) -> [kinfo_proc]? {
            var entries = [kinfo_proc](repeating: kinfo_proc(), count: count)
            var size = count * stride
            // On ENOMEM sysctl may have copied a partial process tree.
            guard sysctl(&mib, 4, &entries, &size, nil, 0) == 0,
                  size > 0, size <= count * stride, size % stride == 0 else { return nil }
            entries.removeLast(count - size / stride)
            return entries
        }
        let entries: [kinfo_proc]
        if capacity > 0, let current = read(capacity), current.count < capacity {
            entries = current
        } else {
            var size = 0
            guard sysctl(&mib, 4, nil, &size, nil, 0) == 0,
                  let current = read(size / stride + 64) else { throw POSIXError(.EIO) }
            entries = current
        }
        capacity = entries.count + 64
        var result = [Int: AuditProcess](minimumCapacity: entries.count)
        let cutoff = Int64(date.timeIntervalSince1970 * 1_000_000)
        for entry in entries {
            var p = entry.kp_proc
            let start = Int64(p.p_starttime.tv_sec) * 1_000_000 + Int64(p.p_starttime.tv_usec)
            guard p.p_pid > 0, start <= cutoff else { continue }
            let command = withUnsafeBytes(of: &p.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            let name = detectClaude ? ClaudeCode.resolve(command) { ProcessImage.executable(pid: p.p_pid) } : command
            result[Int(p.p_pid)] = AuditProcess(name: name, parent: Int(entry.kp_eproc.e_ppid), started: start)
        }
        return result
    }

    struct Interfaces {
        var names = [UInt32: String]()
        var homeDevice: String?
    }

    static func interfaces(for ip: String?) -> Interfaces? {
        guard let ip else { return nil }
        var address = in_addr(), list: UnsafeMutablePointer<ifaddrs>?
        guard inet_pton(AF_INET, ip, &address) == 1, getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var result = Interfaces()
        var next = list
        while let entry = next?.pointee {
            next = entry.ifa_next
            guard let sa = entry.ifa_addr else { continue }
            if sa.pointee.sa_family == AF_LINK {
                let index = sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { $0.pointee.sdl_index }
                result.names[UInt32(index)] = String(cString: entry.ifa_name)
                continue
            }
            guard result.homeDevice == nil, sa.pointee.sa_family == AF_INET,
                  entry.ifa_flags & UInt32(IFF_UP) != 0 else { continue }
            let name = String(cString: entry.ifa_name)
            if name.hasPrefix("utun"), sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1, {
                $0.pointee.sin_addr.s_addr == address.s_addr
            }) { result.homeDevice = name }
        }
        return result
    }

    static func capture(groups: [WatchGroup], running: [Int: AuditProcess], includingChildren: Bool = true) -> Self {
        var names = [Int: String]()
        if !includingChildren {
            let wanted = Set(groups.lazy.filter(\.enabled).flatMap(\.processes))
            for (pid, process) in running where wanted.contains(process.name) { names[pid] = process.name }
            return Self(names: names)
        }
        let owners = tree(running, groups: groups)
        for pid in owners.keys { names[pid] = running[pid]?.name }
        return Self(owners: owners, names: names)
    }

    static func localNames() -> [String: String] {
        guard let text = try? String(contentsOfFile: "/etc/hosts", encoding: .utf8) else { return [:] }
        var names = [String: String]()
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.prefix { $0 != "#" }.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 2, fields[1].utf8.count <= 253 else { continue }
            names[String(fields[0])] = String(fields[1])
        }
        return names
    }
}
