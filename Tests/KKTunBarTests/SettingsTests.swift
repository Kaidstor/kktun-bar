import Testing
@testable import KKTunBar

@Test func deletingGroupsThroughCLILeavesNoStaleOrDuplicateHistorySteps() {
    var nav = SettingsNavigation()
    for page in ["Gemini", "Claude", "Gemini", "Codex", "Claude"] { nav.select(page) }
    nav.moveBack()
    nav.reconcile(["Gemini", "Codex"])
    #expect(nav.selected == "Codex")
    #expect(nav.forward.isEmpty)
    nav.moveBack()
    #expect(nav.selected == "Gemini")
    nav.moveBack()
    #expect(nav.selected == "")
    nav.moveForward()
    nav.reconcile(["Codex"])
    #expect(nav.selected == "")
    nav.moveForward()
    #expect(nav.selected == "Codex")
    nav.moveBack()
    nav.select("Other")
    #expect(nav.forward.isEmpty)
}

@Test func settingsSearchMatchesAllTermsWithinOnePage() {
    let query = " 10820   AGY "
    #expect(SettingsNavigation.matches(.gemini, query: query))
    #expect(!SettingsNavigation.matches(.codex, query: query))
    #expect(SettingsNavigation.matches(nil, query: "фильтр macos"))
    #expect(!SettingsNavigation.matches(nil, query: "фильтр agy"))
}
