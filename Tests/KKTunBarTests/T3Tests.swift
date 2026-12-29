import Foundation
import SQLite3
import Testing
@testable import KKTunBar

@Test func concurrentAgentCommandsKeepTheirOwnThreadAndRejectStaleOrAmbiguousOwners() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    let environment = UUID().uuidString.lowercased()
    try environment.write(to: dir.appendingPathComponent("environment-id"), atomically: true, encoding: .utf8)
    var db: OpaquePointer?
    try #require(sqlite3_open(dir.appendingPathComponent("statev2.sqlite").path, &db) == SQLITE_OK)
    defer { sqlite3_close(db) }
    let sql = """
    CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, title TEXT, deleted_at TEXT);
    CREATE TABLE orchestration_v2_projection_provider_threads (thread_id TEXT, driver TEXT, payload_json TEXT);
    INSERT INTO orchestration_v2_projection_threads VALUES
        ('t:a%3A1','Release',NULL), ('t:b','Tests',NULL), ('t:c','Review',NULL);
    INSERT INTO orchestration_v2_projection_provider_threads VALUES
        ('t:a%3A1','codex','{"nativeThreadRef":{"nativeId":"one"}}'),
        ('t:b','codex','{"nativeThreadRef":{"nativeId":"two"}}'),
        ('t:c','claudeAgent','{"nativeThreadRef":{"nativeId":"one"}}'),
        ('t:c','antigravity','{"nativeThreadRef":{"nativeId":"unique"}}'),
        ('t:a%3A1','antigravity','{"nativeThreadRef":{"nativeId":"shared"}}'),
        ('t:b','antigravity','{"nativeThreadRef":{"nativeId":"shared"}}');
    """
    try #require(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
    var registry = T3Registry(directory: dir)
    let group = WatchGroup(name: "Agents", processes: ["codex", "agy", "claude"])
    var procs = [10: AuditProcess(name: "codex", parent: 1, started: 1),
                 20: AuditProcess(name: "claude", parent: 1, started: 1),
                 30: AuditProcess(name: "agy", parent: 1, started: 1)]
    var network = Network()
    for (pid, root) in [(11,10), (12,10), (21,20), (31,30), (32,30)] {
        procs[pid] = AuditProcess(name: "zsh", parent: root, started: 2)
        procs[pid + 100] = AuditProcess(name: "curl", parent: pid, started: 3)
        network.connections.append(Connection(process: "curl", pid: pid + 100, transport: "tcp4",
                                              local: "local:3000", remote: "1.1.1.1:443", device: "en0",
                                              state: "Established", bytes: Bytes()))
        registry.register(T3Registration(pid: pid, started: 2, id: pid == 11 ? "t:a%3A1" : "",
                                         codex: pid == 12 ? "two" : "", agy: pid == 31 ? "shared" : "unique",
                                         claude: pid == 21 ? "one" : ""))
    }
    var earlier = AuditScope()
    registry.attach(to: &earlier, processes: [:], network: Network(), sampledAt: Date(timeIntervalSince1970: 0))
    var scope = AuditScope.capture(groups: [group], running: procs)
    registry.attach(to: &scope, processes: procs, network: network)
    #expect(scope.threads[111]?.url?.absoluteString == "t3code://threads/\(environment)/t:a%253A1")
    #expect(scope.threads[112]?.title == "Tests")
    #expect(scope.threads[121]?.title == "Review")
    #expect(scope.threads[131] == nil)
    #expect(scope.threads[132]?.title == "Review")
    var snapshot = Snapshot()
    snapshot.configure(WatchConfig(groups: [group], audit: true))
    snapshot.update(Sample(network: network, scope: scope))
    procs[11] = AuditProcess(name: "zsh", parent: 10, started: 3)
    scope = AuditScope.capture(groups: [group], running: procs)
    registry.attach(to: &scope, processes: procs, network: network)
    #expect(scope.threads[111] == nil)
    snapshot.update(Sample(network: Network(), scope: scope))
    let previous = snapshot.audit.report(history: true, problem: nil).history?.first { $0.pid == 111 }
    #expect(previous?.thread?.title == "Release" && previous?.active == false)
}

@Test(arguments: [false, true])
func batchNativeLookupRejectsAmbiguityInsideBatchWithoutBreakingSiblingsOrStrictChecks(indexed: Bool) throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    try UUID().uuidString.lowercased().write(to: dir.appendingPathComponent("environment-id"), atomically: true, encoding: .utf8)
    var db: OpaquePointer?
    try #require(sqlite3_open(dir.appendingPathComponent("statev2.sqlite").path, &db) == SQLITE_OK)
    defer { sqlite3_close(db) }
    let sql = """
    CREATE TABLE orchestration_v2_projection_threads (thread_id TEXT PRIMARY KEY, title TEXT, deleted_at TEXT);
    CREATE TABLE orchestration_v2_projection_provider_threads (thread_id TEXT, driver TEXT, payload_json TEXT);
    INSERT INTO orchestration_v2_projection_threads VALUES
        ('t:ok1','First',NULL), ('t:ok2','Second',NULL),
        ('t:amb1','One',NULL), ('t:amb2','Two',NULL),
        ('t:amb3','Valid',NULL), ('t:amb4','   ',NULL),
        ('t:del','Deleted','2026-01-01T00:00:00Z'), ('t:live','Active',NULL);
    INSERT INTO orchestration_v2_projection_provider_threads VALUES
        ('t:ok1','codex','{"nativeThreadRef":{"nativeId":"ok-1"}}'),
        ('t:amb1','codex','{'),
        ('t:ok2','codex','{"nativeThreadRef":{"nativeId":"ok-2"}}'),
        ('t:ok2','codex','{"nativeThreadRef":{"nativeId":"ok-2"}}'),
        ('t:amb1','codex','{"nativeThreadRef":{"nativeId":"amb-live"}}'),
        ('t:amb2','codex','{"nativeThreadRef":{"nativeId":"amb-live"}}'),
        ('t:amb4','codex','{"nativeThreadRef":{"nativeId":"amb-blank"}}'),
        ('t:amb3','codex','{"nativeThreadRef":{"nativeId":"amb-blank"}}'),
        ('t:del','codex','{"nativeThreadRef":{"nativeId":"reused"}}'),
        ('t:live','codex','{"nativeThreadRef":{"nativeId":"reused"}}');
    """
    try #require(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
    if indexed {
        let index = """
        ALTER TABLE orchestration_v2_projection_provider_threads ADD COLUMN provider_instance_id TEXT;
        UPDATE orchestration_v2_projection_provider_threads SET provider_instance_id='first' WHERE thread_id IN ('t:ok1','t:amb1','t:amb3');
        UPDATE orchestration_v2_projection_provider_threads SET provider_instance_id='second' WHERE thread_id IN ('t:ok2','t:amb2');
        CREATE INDEX orchestration_v2_projection_provider_threads_native_id_idx ON orchestration_v2_projection_provider_threads(
            driver, provider_instance_id,
            CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.nativeThreadRef.nativeId') END, thread_id
        ) WHERE (CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.nativeThreadRef.nativeId') END) IS NOT NULL;
        """
        try #require(sqlite3_exec(db, index, nil, nil, nil) == SQLITE_OK)
    }
    var registry = T3Registry(directory: dir)
    let group = WatchGroup(name: "Agents", processes: ["codex", "claude"])
    var procs: [Int: AuditProcess] = [10: AuditProcess(name: "codex", parent: 1, started: 1)]
    var network = Network()
    let cases: [(pid: Int, id: String, native: String)] = [
        (11, "", "ok-1"),
        (12, "", "ok-2"),
        (13, "", "amb-live"),
        (14, "", "amb-blank"),
        (15, "", "reused"),
        (16, "t:ok1", "ok-1"),
        (17, "t:ok1", "ok-2"),
    ]
    for item in cases {
        procs[item.pid] = AuditProcess(name: "zsh", parent: 10, started: 2)
        procs[item.pid + 100] = AuditProcess(name: "curl", parent: item.pid, started: 3)
        network.connections.append(Connection(process: "curl", pid: item.pid + 100, transport: "tcp4",
                                              local: "local:3000", remote: "1.1.1.1:443", device: "en0",
                                              state: "Established", bytes: Bytes()))
        registry.register(T3Registration(pid: item.pid, started: 2, id: item.id, codex: item.native, agy: "", claude: ""))
    }
    procs[20] = AuditProcess(name: "claude", parent: 11, started: 3)
    procs[120] = AuditProcess(name: "curl", parent: 20, started: 4)
    network.connections.append(Connection(process: "curl", pid: 120, transport: "tcp4",
                                          local: "local:3000", remote: "1.1.1.1:443", device: "en0",
                                          state: "Established", bytes: Bytes()))
    var scope = AuditScope.capture(groups: [group], running: procs)
    registry.attach(to: &scope, processes: procs, network: network)
    #expect(scope.threads[111]?.title == "First")
    #expect(scope.threads[112]?.title == "Second")
    #expect(scope.threads[113] == nil)
    #expect(scope.threads[114] == nil)
    #expect(scope.threads[115]?.title == "Active")
    #expect(scope.threads[116]?.title == "First")
    #expect(scope.threads[117] == nil)
    #expect(scope.threads[120] == nil)
}
