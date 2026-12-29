import SwiftUI

struct GroupEditor: View {
    let model: Monitor
    let original: WatchGroup?
    let saved: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var processes: String
    @State private var ports: String
    @State private var expected: Expectation
    @State private var error: String?

    init(model: Monitor, original: WatchGroup?, saved: @escaping (String) -> Void) {
        self.model = model
        self.original = original
        self.saved = saved
        let group = original ?? WatchGroup(name: "", processes: [])
        _name = State(initialValue: group.name)
        _processes = State(initialValue: group.processes.joined(separator: ", "))
        _ports = State(initialValue: group.ports.map(String.init).joined(separator: ", "))
        _expected = State(initialValue: group.expected)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(original == nil ? "Новая группа" : "Изменить группу").font(.title2.bold())
            Form {
                TextField("Название", text: $name)
                TextField("Процессы", text: $processes, prompt: Text("Например, agy, Antigravity"))
                TextField("Порты", text: $ports)
                Picker("Ожидаемый маршрут", selection: $expected) {
                    ForEach(Expectation.allCases, id: \.self) { Text($0.title).tag($0) }
                }
            }
            Text("Имена процессов и порты разделяйте запятыми. Маршрут задаёт, когда показывать предупреждение. Блокировка настраивается отдельно.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let error { Text(error).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Сохранить") { save() }.keyboardShortcut(.defaultAction)
            }
        }.frame(width: 420).padding(24)
    }

    private func save() {
        do {
            let change = try WatchChange.form(original: original, name: name, processes: processes,
                                              ports: ports, expected: expected)
            try model.saveChange(change, editing: original)
            saved(change.rename ?? change.name)
        } catch { self.error = (error as? BarError)?.description ?? "Не удалось сохранить группу" }
    }
}

extension WatchChange {
    static func form(original: WatchGroup?, name: String, processes: String, ports: String,
                     expected: Expectation) throws -> Self {
        func list(_ value: String) -> [String] {
            value.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        }
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let names = list(processes)
        let numbers = try list(ports).map { value -> Int in
            guard let port = Int(value), (1...65535).contains(port) else {
                throw BarError("Нужны номера портов от 1 до 65535 через запятую.")
            }
            return port
        }
        return Self(action: original == nil ? .add : .edit, name: original?.name ?? title,
                    processes: original?.processes == names ? [] : names, ports: numbers,
                    expected: expected, rename: original != nil && original?.name != title ? title : nil)
    }
}
