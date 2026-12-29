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

    func selectedNames(includingChildren: Bool) -> [Int: String] {
        if includingChildren { return names }
        return names.filter { pid, _ in owners[pid]?.contains(where: { $0.rootPID == pid }) == true }
    }

    static func runningProcesses(at date: Date, detectClaude: Bool) throws -> [Int: AuditProcess] {
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_UID, Int32(geteuid())]
        let stride = MemoryLayout<kinfo_proc>.stride
        var size = 0
        guard sysctl(&mib, 4, nil, &size, nil, 0) == 0 else { throw POSIXError(.EIO) }
        var entries = [kinfo_proc](repeating: kinfo_proc(), count: size / stride + 64)
        let code = entries.withUnsafeMutableBytes { bytes in
            size = bytes.count
            return sysctl(&mib, 4, bytes.baseAddress, &size, nil, 0)
        }
        guard code == 0, size > 0, size % stride == 0 else { throw POSIXError(.EIO) }
        var result = [Int: AuditProcess]()
        let cutoff = Int64(date.timeIntervalSince1970 * 1_000_000)
        for i in 0..<(size / stride) {
            var p = entries[i].kp_proc
            let start = Int64(p.p_starttime.tv_sec) * 1_000_000 + Int64(p.p_starttime.tv_usec)
            guard p.p_pid > 0, start <= cutoff else { continue }
            let command = withUnsafeBytes(of: &p.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            let name = detectClaude ? ClaudeCode.resolve(command) { ProcessImage.executable(pid: p.p_pid) } : command
            result[Int(p.p_pid)] = AuditProcess(name: name, parent: Int(entries[i].kp_eproc.e_ppid), started: start)
        }
        return result
    }

    static func tunnel(for ip: String?) -> String? {
        guard let ip else { return nil }
        var address = in_addr(), list: UnsafeMutablePointer<ifaddrs>?
        guard inet_pton(AF_INET, ip, &address) == 1, getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var next = list
        while let entry = next?.pointee {
            next = entry.ifa_next
            guard let sa = entry.ifa_addr, sa.pointee.sa_family == AF_INET,
                  entry.ifa_flags & UInt32(IFF_UP) != 0 else { continue }
            let name = String(cString: entry.ifa_name)
            if name.hasPrefix("utun"), sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1, {
                $0.pointee.sin_addr.s_addr == address.s_addr
            }) { return name }
        }
        return nil
    }

    static func capture(groups: [WatchGroup], running: [Int: AuditProcess]) -> Self {
        let owners = tree(running, groups: groups)
        var names = [Int: String]()
        for pid in owners.keys { names[pid] = running[pid]?.name }
        return Self(owners: owners, names: names)
    }

    static func capture(groups: [WatchGroup], at date: Date) -> Self {
        do {
            let detectClaude = groups.contains { $0.enabled && $0.processes.contains(ClaudeCode.name) }
            let running = try runningProcesses(at: date, detectClaude: detectClaude)
            return capture(groups: groups, running: running)
        } catch { return Self(error: "Не удалось получить дерево процессов") }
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
