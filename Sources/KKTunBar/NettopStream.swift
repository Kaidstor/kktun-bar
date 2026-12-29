import Foundation
import Darwin

struct NettopFrame: Sendable {
    let data: Data
    let date: Date
    let instant: TimeInterval
}

struct NettopFrames {
    enum Failure: Error { case invalid, stale }
    private var bytes = Data()
    private var scan = 0
    private var start: (date: Date, instant: TimeInterval)?

    // nettop has no footer. A short read (even a full line) can split a socket list.
    mutating func append(_ chunk: Data, at date: Date = Date(),
                         instant: TimeInterval = ProcessInfo.processInfo.systemUptime) throws -> NettopFrame? {
        guard bytes.count + chunk.count <= 2 * 1024 * 1024 else { throw Failure.invalid }
        bytes.append(chunk)
        // Keep offsets relative to the same buffer until the scan finishes.
        var boundary: Int?
        let previous = start
        try bytes.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard let base = buffer.baseAddress else { return }
            while let next = memchr(base + scan, 10, buffer.count - scan) {
                let end = base.distance(to: next)
                var line = buffer[scan..<end]
                // A socket row already ending in CRLF can reach us as CR CR LF through the terminal.
                while line.last == 13 { line = line.dropLast() }
                if line.first == 44 {
                    guard line.elementsEqual(",interface,state,bytes_in,bytes_out,".utf8) else { throw Failure.invalid }
                    if let start {
                        guard boundary == nil, (0.25...2.5).contains(date.timeIntervalSince(start.date)),
                              (0.25...2.5).contains(instant - start.instant) else { throw Failure.stale }
                        boundary = scan
                    }
                    start = (date, instant)
                } else {
                    guard start != nil, line.last == 44 else { throw Failure.invalid }
                }
                scan = end + 1
            }
        }
        guard let boundary, let previous else { return nil }
        let frame = NettopFrame(data: bytes.prefix(boundary), date: previous.date, instant: previous.instant)
        bytes = Data(bytes[boundary...])
        scan -= boundary
        return frame
    }
}

@MainActor
final class NettopStream {
    private let process = Process()
    private let source: DispatchSourceRead
    private var frames = NettopFrames()
    private let receive: (NettopStream, NettopFrame?) -> Void

    // Foundation starts a process group leader. Leave that group before setsid.
    // The controlling terminal sends SIGHUP even if the panel itself gets SIGKILL.
    static func runChild() -> Never {
        let parent = getppid()
        guard parent > 1, isatty(STDIN_FILENO) == 1, isatty(STDOUT_FILENO) == 1,
              getpgrp() != getpid() || setpgid(0, getpgid(parent)) == 0,
              setsid() >= 0, ioctl(STDOUT_FILENO, TIOCSCTTY, 0) == 0 else { _exit(1) }
        signal(SIGHUP, SIG_DFL)
        guard getppid() == parent else { _exit(1) }
        var names = Array(CommandLine.arguments.dropFirst(2))
        guard !names.isEmpty else { _exit(1) }
        if names == ["--audit"] { names.removeAll() }
        let binary = "/usr/bin/nettop"
        var argv = ([binary] + Sampler.nettopArguments(names, stream: true)).map { strdup($0) } + [nil]
        execv(binary, &argv)
        _exit(1)
    }

    init(processes: [String], receive: @escaping (NettopStream, NettopFrame?) -> Void) throws {
        self.receive = receive
        // A pipe buffers multiple snapshots on macOS. A terminal makes nettop flush each line.
        var master: Int32 = -1, slave: Int32 = -1
        guard openpty(&master, &slave, nil, nil, nil) == 0 else { throw NettopFrames.Failure.invalid }
        let output = FileHandle(fileDescriptor: slave, closeOnDealloc: true)
        defer { try? output.close() }
        guard fcntl(master, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(master, F_SETFL, O_NONBLOCK) == 0 else {
            close(master)
            throw NettopFrames.Failure.invalid
        }
        source = DispatchSource.makeReadSource(fileDescriptor: master, queue: .main)
        source.setCancelHandler { [master] in close(master) }
        source.setEventHandler { [weak self] in self?.drain() }
        source.activate()
        process.executableURL = Bundle.main.executableURL
        process.arguments = ["--nettop-stream"] + (processes.isEmpty ? ["--audit"] : processes)
        // EOF on stdin makes a continuous nettop spin.
        process.standardInput = output
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do { try process.run() }
        catch { source.cancel(); throw error }
    }

    func stop() {
        guard !source.isCancelled else { return }
        source.cancel()
        if process.isRunning { process.terminate() }
    }

    private func drain() {
        guard !source.isCancelled else { return }
        var chunk = Data(count: 32 * 1024)
        let n = chunk.withUnsafeMutableBytes { Darwin.read(Int32(source.handle), $0.baseAddress, $0.count) }
        if n < 0 && (errno == EAGAIN || errno == EINTR) { return }
        do {
            guard n > 0 else { throw NettopFrames.Failure.invalid }
            chunk.count = n
            if let frame = try frames.append(chunk) { receive(self, frame) }
        } catch {
            stop()
            receive(self, nil)
        }
    }
}
