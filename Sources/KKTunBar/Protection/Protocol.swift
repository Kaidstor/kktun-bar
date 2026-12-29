import Foundation

enum FilterID {
    static let host = "ru.kaidstor.kktun-bar"
    static let provider = host + ".filter"
    static let policyKey = "BlockPolicy1"
    // macOS may still run the previous extension while its replacement starts listening.
    static var service: String {
        let options = Bundle.main.infoDictionary?["NetworkExtension"] as? [String: Any]
        return options?["NEMachServiceName"] as? String ?? Bundle.main.object(forInfoDictionaryKey: "FilterService") as? String ?? ""
    }
    static var team: String { service.components(separatedBy: ".").first ?? "" }

    static func requirement(_ id: String) -> String {
        "anchor apple generic and identifier \"" + id + "\" and certificate leaf[subject.OU] = \"" + team + "\""
    }
}

struct BlockEvent: Codable, Equatable, Identifiable, Sendable {
    let id: UUID
    let time: Date
    let group: String
    let process: String
    let mode: BlockMode
    let port: Int?
    var reason: BlockReason?

    var summary: String {
        mode.title + (port.map { " · порт \($0)" } ?? "")
    }
}

struct FilterReceipt: Codable, Sendable {
    let policy: BlockPolicy
    let events: [BlockEvent]
    let unidentified: Int
#if APP_STORE
    var flows: [FlowEntry] = []
#endif
}

@objc(KKFilterReporting) protocol FilterReporting {
    func snapshot(reply: @escaping (Data?) -> Void)
}
