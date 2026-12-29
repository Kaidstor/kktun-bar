import Foundation
import Darwin

final class ControlSocket {
    typealias Handler = @MainActor @Sendable (BarCommand) async throws -> ControlReply
    static let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/kktun-bar")
    private static let unavailable = BarError("Нет связи с KKTun Bar. Откройте ~/Applications/KKTun Bar.app")
    private static let maxRequest = 16384
    private let listener: DispatchSourceRead

    private static func endpoint(_ directory: URL) throws -> (Int32, sockaddr_un) {
        try privateDirectory(directory)
        let bytes = Array(directory.appendingPathComponent("control.sock").path.utf8) + [UInt8(0)]
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else {
            throw BarError("Слишком длинный путь к control.sock")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw unavailable }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            close(fd)
            throw unavailable
        }
        return (fd, address)
    }

    private static func checkPeer(_ fd: Int32) throws {
        var uid: uid_t = 0, gid: gid_t = 0, yes: Int32 = 1
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid(),
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes))) == 0,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            throw BarError("Не удалось подтвердить владельца сокета")
        }
    }

    private static func wait(_ fd: Int32, _ events: Int32, until deadline: TimeInterval) throws {
        var event = pollfd(fd: fd, events: Int16(events), revents: 0)
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        guard remaining > 0, poll(&event, 1, Int32(remaining * 1000)) > 0 else {
            throw BarError("Время ожидания ответа KKTun Bar истекло")
        }
    }

    private static func readLine(_ fd: Int32, limit: Int, timeout: Double) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while data.count <= limit {
            try wait(fd, POLLIN, until: deadline)
            let n = recv(fd, &buffer, buffer.count, 0)
            guard n > 0 else { throw unavailable }
            let chunk = buffer.prefix(n).prefix { $0 != 10 }
            data.append(contentsOf: chunk)
            if chunk.count < n, data.count <= limit { return data }
        }
        throw BarError("Слишком длинное сообщение")
    }

    private static func writeLine(_ value: some Encodable, to fd: Int32) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .millisecondsSince1970
        let data = try encoder.encode(value) + Data([10])
        let deadline = ProcessInfo.processInfo.systemUptime + 2
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                try wait(fd, POLLOUT, until: deadline)
                let n = send(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
                guard n > 0 else { throw unavailable }
                offset += n
            }
        }
    }

    static func call(_ request: ControlRequest, directory: URL = ControlSocket.directory) throws -> Data {
        guard FileManager.default.fileExists(atPath: directory.path) else { throw unavailable }
        var (fd, address) = try endpoint(directory)
        defer { close(fd) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result != 0 {
            guard errno == EINPROGRESS else { throw unavailable }
            try wait(fd, POLLOUT, until: ProcessInfo.processInfo.systemUptime + 2)
        }
        try checkPeer(fd)
        try writeLine(request, to: fd)
        return try readLine(fd, limit: 512 * 1024, timeout: 20)
    }

    typealias RegistrationHandler = @MainActor @Sendable (T3Registration) -> Void

    private static func serve(_ fd: Int32, capacity: DispatchSemaphore, registration: RegistrationHandler?,
                              handler: @escaping Handler) {
        @Sendable func finish(_ reply: ControlReply?) {
            if let reply { try? writeLine(reply, to: fd) }
            close(fd)
            capacity.signal()
        }
        do { try checkPeer(fd) } catch { finish(nil); return }
        do {
            let input = try readLine(fd, limit: maxRequest, timeout: 2)
            guard let request = try? JSONDecoder().decode(ControlRequest.self, from: input) else {
                throw BarError("Нужна строка JSON с version и args")
            }
            if request.version == 1, request.args.first == "t3.attach", let registration {
                let marker = T3Registration.read(peer: fd, args: request.args)
                finish(nil)
                if let marker { Task { @MainActor in registration(marker) } }
                return
            }
            let command = try request.command()
            Task { @MainActor in
                let reply: ControlReply
                do { reply = try await handler(command) } catch { reply = .failure(error) }
                DispatchQueue.global(qos: .utility).async { finish(reply) }
            }
        } catch { finish(.failure(error)) }
    }

    init(directory: URL = ControlSocket.directory, registration: RegistrationHandler? = nil,
         handler: @escaping Handler) throws {
        var (fd, address) = try Self.endpoint(directory)
        let socketPath = directory.appendingPathComponent("control.sock").path
        let lock = open(directory.appendingPathComponent("control.lock").path,
                        O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        do {
            // Only the lock holder may remove a socket left behind after a crash.
            guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
                throw BarError("Другой экземпляр KKTun Bar уже управляет слежением")
            }
            var info = stat()
            if lstat(socketPath, &info) == 0 {
                guard info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == geteuid(), unlink(socketPath) == 0 else {
                    throw BarError("Путь control.sock занят другим файлом")
                }
            }
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard result == 0, chmod(socketPath, 0o600) == 0, listen(fd, 16) == 0 else {
                throw BarError("Не удалось запустить локальный API")
            }
        } catch {
            if lock >= 0 { close(lock) }
            close(fd)
            throw error
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue(label: "bar.accept"))
        let capacity = DispatchSemaphore(value: 12)
        source.setEventHandler { [fd] in
            let client = accept(fd, nil, nil)
            guard client >= 0 else { return }
            guard capacity.wait(timeout: .now()) == .success else { close(client); return }
            DispatchQueue.global(qos: .utility).async {
                Self.serve(client, capacity: capacity, registration: registration, handler: handler)
            }
        }
        source.setCancelHandler { [fd] in
            close(fd)
            unlink(socketPath)
            close(lock)
        }
        listener = source
        source.resume()
    }

    deinit { listener.cancel() }
}
