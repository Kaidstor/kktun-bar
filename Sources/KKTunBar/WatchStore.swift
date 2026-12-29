import Foundation

func privateDirectory(_ directory: URL) throws {
    var info = stat()
    if lstat(directory.path, &info) != 0 {
        guard errno == ENOENT else { throw BarError("Нет доступа к каталогу kktun-bar") }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        guard lstat(directory.path, &info) == 0 else { throw BarError("Не удалось создать каталог kktun-bar") }
    }
    guard info.st_uid == geteuid(),
          info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o777 == 0o700 else {
        throw BarError("Нужен собственный каталог kktun-bar с правами 0700, без симлинка")
    }
}

struct WatchStore {
    let directory: URL
    private var file: URL { directory.appendingPathComponent("config.json") }
    private var original: Data?
    private(set) var current = WatchConfig()

    init(directory: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/kktun-bar")) {
        self.directory = directory
    }

    private func contents() throws -> Data? {
        let fd = open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw BarError("Не удалось открыть config.json") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFREG,
              info.st_nlink == 1, info.st_mode & 0o022 == 0, info.st_size <= 65536 else {
            throw BarError("Проверьте владельца, права и размер config.json (до 64 КиБ)")
        }
        let data = try FileHandle(fileDescriptor: fd, closeOnDealloc: false).read(upToCount: 65537) ?? Data()
        guard data.count == info.st_size else { throw BarError("config.json изменился во время чтения") }
        return data
    }

    mutating func reload(create: Bool = true) throws {
        if create { try privateDirectory(directory) }
        guard let data = try contents() else {
            if original != nil { throw BarError("config.json удалён. Сохранены последние настройки в памяти") }
            if create { try save(current) }
            return
        }
        if data == original { return }
        guard let config = try? JSONDecoder().decode(WatchConfig.self, from: data),
              let object = try? JSONSerialization.jsonObject(with: data) as? NSDictionary,
              try object.isEqual(JSONSerialization.jsonObject(with: JSONEncoder().encode(config))) else {
            throw BarError("Ошибка формата config.json. Проверьте поля и типы групп")
        }
        current = try config.validated()
        original = data
    }

    mutating func save(_ config: WatchConfig) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let config = try config.validated()
        let bytes = try encoder.encode(config) + Data([10])
        guard bytes.count <= 65536 else { throw BarError("Размер config.json превышает 64 КиБ") }
        let tmp = directory.appendingPathComponent(".\(UUID().uuidString).tmp")
        let fd = open(tmp.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw BarError("Не удалось создать временный файл настроек") }
        defer { close(fd); unlink(tmp.path) }
        try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: bytes)
        guard fsync(fd) == 0 else { throw BarError("Не удалось записать настройки") }
        guard try contents() == original else { throw BarError("Настройки изменились. Повторите после watch list") }
        guard rename(tmp.path, file.path) == 0 else { throw BarError("Не удалось заменить config.json") }
        current = config
        original = bytes
    }
}
