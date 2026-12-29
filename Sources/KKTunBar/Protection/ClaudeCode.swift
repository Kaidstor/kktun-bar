import Foundation

enum ClaudeCode {
    static let name = "claude"
    static let versions: String = {
#if APP_STORE
        // The sandbox home is the app container, not the native CLI install location.
        if let home = getpwuid(geteuid())?.pointee.pw_dir {
            return String(cString: home) + "/.local/share/claude/versions"
        }
#endif
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/share/claude/versions").resolvingSymlinksInPath().path
    }()

    static func resolve(_ command: String, versions: String = ClaudeCode.versions, executable: () -> String?) -> String {
        // The native installer links ~/.local/bin/claude to a binary named after its version.
        guard let first = command.utf8.first, (48...57).contains(first),
              command.contains("."), let path = executable(),
              path.hasPrefix(versions + "/") else { return command }
        let file = path.dropFirst(versions.count + 1)
        let parts = file.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } }),
              file.prefix(Int(MAXCOMLEN)) == command else { return command }
        return name
    }
}

enum ProcessImage {
    static func executable(pid: pid_t) -> String? {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
        guard length > 0 else { return nil }
        return String(decoding: buffer.prefix(Int(length)), as: UTF8.self)
    }

    static func arguments(pid: pid_t) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        return parseProcArgs2(buffer[..<size])
    }

    static func parseProcArgs2(_ buffer: ArraySlice<UInt8>) -> [String]? {
        let base = buffer.startIndex
        guard buffer.count >= MemoryLayout<Int32>.size else { return nil }
        let argc = buffer.withUnsafeBytes { Int($0.loadUnaligned(as: Int32.self)) }
        guard argc > 0, argc <= 4096 else { return nil }
        var index = base + MemoryLayout<Int32>.size
        let end = buffer.endIndex
        while index < end && buffer[index] != 0 { index += 1 }
        while index < end && buffer[index] == 0 { index += 1 }
        var args = [String]()
        args.reserveCapacity(min(argc, 32))
        for _ in 0..<argc {
            guard index < end else { break }
            let start = index
            while index < end && buffer[index] != 0 { index += 1 }
            args.append(String(decoding: buffer[start..<index], as: UTF8.self))
            if index < end { index += 1 }
        }
        return args.count == argc ? args : nil
    }
}
