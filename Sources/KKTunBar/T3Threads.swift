import Foundation
import Darwin
import SQLite3

struct T3Thread: Codable, Equatable, Sendable {
    let environmentID: String
    let id: String
    let title: String

    var url: URL? {
        var components = URLComponents()
        components.scheme = "t3code"
        components.host = "threads"
        components.path = "/\(environmentID)/\(id)"
        return components.url
    }
}

struct T3Registration: Sendable {
    let pid: Int
    let started: Int64
    let id: String
    let codex: String
    let agy: String
    let claude: String

    static func validID(_ value: String) -> Bool {
        (1...512).contains(value.utf8.count) && value != "." && value != ".." &&
        value.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) ||
            (97...122).contains($0) || [37, 45, 46, 58, 95].contains($0) }
    }

    static func read(peer fd: Int32, args: [String]) -> Self? {
        guard args.count == 5, args.dropFirst().contains(where: { !$0.isEmpty }),
              args.dropFirst().allSatisfy({ $0.isEmpty || validID($0) }) else { return nil }
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout.size(ofValue: pid))
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0, pid > 1 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              info.pbi_uid == geteuid(), info.pbi_pid == pid else { return nil }
        let started = Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec)
        return Self(pid: Int(pid), started: started, id: args[1], codex: args[2], agy: args[3], claude: args[4])
    }
}

struct T3Registry {
    private static let maxBatchKeys = 128
    private static let maxCacheEntries = 128
    private static var transient: sqlite3_destructor_type {
        unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    }

    private struct Lookup: Hashable {
        let driver: String
        let thread: String
        let native: String
    }

    private enum BatchMatch {
        case single(T3Thread?)
        case ambiguous
    }

    let directory: URL
    private var entries = [Int: T3Registration]()
    private var cache = [Lookup: (until: Date, thread: T3Thread?)]()

    init(directory: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".t3/userdata")) {
        self.directory = directory
    }

    mutating func register(_ marker: T3Registration) {
        if entries.count < 1024 || entries[marker.pid] != nil { entries[marker.pid] = marker }
    }

    mutating func attach(to scope: inout AuditScope, processes: [Int: AuditProcess], network: Network,
                         sampledAt: Date = Date()) {
        guard !entries.isEmpty else { return }
        // Registrations can arrive while awaiting the network sample for an older process tree.
        let cutoff = Int64(sampledAt.timeIntervalSince1970 * 1_000_000)
        if entries.contains(where: { $0.value.started <= cutoff && processes[$0.key]?.started != $0.value.started }) {
            entries = entries.filter { $0.value.started > cutoff || processes[$0.key]?.started == $0.value.started }
        }
        guard !entries.isEmpty else { return }
        let now = Date()
        if cache.values.contains(where: { $0.until <= now }) {
            cache = cache.filter { $0.value.until > now }
        }
        var pids = Set<Int>()
        for row in network.connections where row.established && scope.owners[row.pid] != nil { pids.insert(row.pid) }
        for row in network.finished where row.established && scope.owners[row.pid] != nil { pids.insert(row.pid) }
        var pending = [Lookup: [Int]]()
        for pid in pids {
            guard let key = lookup(for: pid, processes: processes) else { continue }
            if let hit = cache[key] {
                scope.threads[pid] = hit.thread
            } else {
                pending[key, default: []].append(pid)
            }
        }
        guard !pending.isEmpty else { return }
        let resolved = resolve(pending.keys)
        for (key, pids) in pending {
            let thread = resolved[key]
            if cache.count >= Self.maxCacheEntries { cache.removeAll(keepingCapacity: true) }
            cache[key] = (now.addingTimeInterval(thread == nil ? 10 : 60), thread)
            for pid in pids { scope.threads[pid] = thread }
        }
    }

    private func lookup(for pid: Int, processes: [Int: AuditProcess]) -> Lookup? {
        var current = pid
        var marker: T3Registration?
        var visited = Set<Int>()
        while let p = processes[current], visited.insert(current).inserted {
            // A nested agent starts its own session. Never borrow the enclosing shell's thread.
            if ["codex", "agy", ClaudeCode.name].contains(p.name) {
                guard let marker else { return nil }
                let driver: String
                let native: String
                switch p.name {
                case "codex": (driver, native) = ("codex", marker.codex)
                case "agy": (driver, native) = ("antigravity", marker.agy)
                default: (driver, native) = ("claudeAgent", marker.claude)
                }
                guard !marker.id.isEmpty || !native.isEmpty else { return nil }
                return Lookup(driver: driver, thread: marker.id, native: native)
            }
            if marker == nil, let entry = entries[current], entry.started == p.started { marker = entry }
            guard let parent = processes[p.parent], parent.started <= p.started else { break }
            current = p.parent
        }
        return nil
    }

    private func resolve(_ keys: some Collection<Lookup>) -> [Lookup: T3Thread] {
        guard let raw = try? String(contentsOf: directory.appendingPathComponent("environment-id"), encoding: .utf8),
              let environment = UUID(uuidString: raw.trimmingCharacters(in: .whitespacesAndNewlines)) else { return [:] }
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        let file = directory.appendingPathComponent("statev2.sqlite").path
        guard sqlite3_open_v2(file, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nil) == SQLITE_OK,
              let db else { return [:] }
        let batch = keys.count > 1
        if batch && sqlite3_exec(db, "BEGIN", nil, nil, nil) != SQLITE_OK { return [:] }
        defer { if batch { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) } }
        let environmentID = environment.uuidString.lowercased()
        var resolved = [Lookup: T3Thread]()
        var nativeOnly = [String: [String]]()
        var direct: OpaquePointer?
        defer { sqlite3_finalize(direct) }
        for key in keys {
            if key.thread.isEmpty {
                if !key.native.isEmpty { nativeOnly[key.driver, default: []].append(key.native) }
            } else if let thread = resolveDirect(key, db: db, statement: &direct, environmentID: environmentID) {
                resolved[key] = thread
            }
        }
        for (driver, natives) in nativeOnly {
            var start = 0
            while start < natives.count {
                let end = min(start + Self.maxBatchKeys, natives.count)
                resolveBatch(driver: driver, natives: natives[start..<end], db: db,
                             environmentID: environmentID, into: &resolved)
                start = end
            }
        }
        return resolved
    }

    // SQLite matches T3's partial expression index only with the same guarded JSON expression.
    private static let rawNativeID = "json_extract(p.payload_json,'$.nativeThreadRef.nativeId')"
    private static let nativeID = "CASE WHEN json_valid(p.payload_json) THEN \(rawNativeID) END"

    private func resolveDirect(_ key: Lookup, db: OpaquePointer, statement: inout OpaquePointer?,
                               environmentID: String) -> T3Thread? {
        if statement == nil {
            let sql = """
            SELECT DISTINCT t.thread_id, t.title
            FROM orchestration_v2_projection_provider_threads AS p
            JOIN orchestration_v2_projection_threads AS t ON t.thread_id=p.thread_id
            WHERE p.driver=?1 AND p.thread_id=?2 AND t.deleted_at IS NULL
              AND (?3='' OR \(Self.nativeID)=?3)
            LIMIT 2
            """
            guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else { return nil }
        }
        guard let statement else { return nil }
        defer { sqlite3_reset(statement) }
        for (i, value) in [key.driver, key.thread, key.native].enumerated() {
            guard sqlite3_bind_text(statement, Int32(i + 1), value, -1, Self.transient) == SQLITE_OK else { return nil }
        }
        guard sqlite3_step(statement) == SQLITE_ROW,
              let thread = Self.readThread(from: statement, idColumn: 0, titleColumn: 1, environmentID: environmentID),
              sqlite3_step(statement) == SQLITE_DONE else { return nil }
        return thread
    }

    private func resolveBatch(driver: String, natives: ArraySlice<String>, db: OpaquePointer,
                              environmentID: String, into resolved: inout [Lookup: T3Thread]) {
        guard !natives.isEmpty else { return }
        let placeholders = Array(repeating: "?", count: natives.count).joined(separator: ",")
        let provider = "orchestration_v2_projection_provider_threads"
        let indexed = "\(provider) AS p INDEXED BY \(provider)_native_id_idx"
        let predicate = "p.driver=?1 AND \(Self.nativeID) IS NOT NULL"
        // The index is ordered by driver, instance, native ID. Seek to each next instance
        // instead of scanning a driver's history. The final NULL also matches unassigned rows.
        let sql = """
        WITH RECURSIVE instances(id) AS (
            SELECT min(p.provider_instance_id) FROM \(indexed) WHERE \(predicate)
            UNION ALL
            SELECT (SELECT min(p.provider_instance_id) FROM \(indexed)
                    WHERE \(predicate) AND p.provider_instance_id > instances.id)
            FROM instances WHERE id IS NOT NULL
        )
        SELECT DISTINCT \(Self.nativeID), t.thread_id, t.title
        FROM instances CROSS JOIN \(indexed)
        JOIN orchestration_v2_projection_threads AS t ON t.thread_id=p.thread_id
        WHERE \(predicate) AND p.provider_instance_id IS instances.id
          AND \(Self.nativeID) IN (\(placeholders)) AND t.deleted_at IS NULL
        """
        func run(_ query: String) -> Int32 {
            runBatch(query, driver: driver, natives: natives, db: db, environmentID: environmentID, into: &resolved)
        }
        guard run(sql) == SQLITE_ERROR else { return }
        // Older T3 databases have no instance index. Retry with validation only for malformed JSON.
        for expression in [Self.rawNativeID, Self.nativeID] {
            let scan = """
            SELECT DISTINCT \(expression), t.thread_id, t.title
            FROM \(provider) AS p JOIN orchestration_v2_projection_threads AS t ON t.thread_id=p.thread_id
            WHERE p.driver=?1 AND t.deleted_at IS NULL AND \(expression) IN (\(placeholders))
            """
            guard run(scan) == SQLITE_ERROR else { return }
        }
    }

    private func runBatch(_ sql: String, driver: String, natives: ArraySlice<String>, db: OpaquePointer,
                          environmentID: String, into resolved: inout [Lookup: T3Thread]) -> Int32 {
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        let prepared = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard prepared == SQLITE_OK, let statement else { return prepared }
        let boundDriver = sqlite3_bind_text(statement, 1, driver, -1, Self.transient)
        guard boundDriver == SQLITE_OK else { return boundDriver }
        for (offset, native) in natives.enumerated() {
            let bound = sqlite3_bind_text(statement, Int32(offset + 2), native, -1, Self.transient)
            guard bound == SQLITE_OK else { return bound }
        }
        var matches = [String: BatchMatch](minimumCapacity: natives.count)
        var status = sqlite3_step(statement)
        while status == SQLITE_ROW {
            if let nativeText = sqlite3_column_text(statement, 0) {
                let native = String(cString: nativeText)
                if matches[native] != nil {
                    matches[native] = .ambiguous
                } else {
                    matches[native] = .single(Self.readThread(from: statement, idColumn: 1, titleColumn: 2,
                                                              environmentID: environmentID))
                }
            }
            status = sqlite3_step(statement)
        }
        guard status == SQLITE_DONE else { return status }
        for (native, match) in matches {
            if case .single(let thread?) = match {
                resolved[Lookup(driver: driver, thread: "", native: native)] = thread
            }
        }
        return SQLITE_DONE
    }

    private static func readThread(from statement: OpaquePointer, idColumn: Int32, titleColumn: Int32,
                                   environmentID: String) -> T3Thread? {
        guard let idText = sqlite3_column_text(statement, idColumn),
              let titleText = sqlite3_column_text(statement, titleColumn) else { return nil }
        let id = String(cString: idText)
        let title = String(cString: titleText).split(whereSeparator: \.isWhitespace).joined(separator: " ")
        guard T3Registration.validID(id), !title.isEmpty else { return nil }
        return T3Thread(environmentID: environmentID, id: id, title: String(title.prefix(200)))
    }
}
