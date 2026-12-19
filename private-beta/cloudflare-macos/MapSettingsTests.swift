import Foundation
// Run: xcrun swiftc -parse-as-library MapSettings.swift MapSettingsTests.swift -o /private/tmp/map-settings-tests && /private/tmp/map-settings-tests
@main
struct MapSettingsTests {
    @MainActor static func main() {
        let suite = "atlassoc.map-settings.tests", defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = MapSettings(defaults: defaults)
        precondition(first.severities == [true, true, true] && first.motion == nil && first.radarOn && first.hidden.isEmpty
                     && !first.globe && first.showMap && !first.fullScreen, "defaults")
        first.severities = [true, false, true]; first.motion = 0; first.radarOn = false; first.hidden = ["SE", "US"]
        first.globe = true; first.showMap = false; first.fullScreen = true
        let next = MapSettings(defaults: UserDefaults(suiteName: suite)!)
        precondition(next.severities == [true, false, true] && next.motion == 0 && !next.radarOn && next.hidden == ["SE", "US"]
                     && next.globe && !next.showMap && next.fullScreen, "remembered")
        precondition(next.takeFullScreenRestore() && !next.takeFullScreenRestore(), "full screen is restored once per launch")
        defaults.set([true], forKey: "atlasSOC.map.severities"); defaults.set(-4, forKey: "atlasSOC.map.motion")
        defaults.set(["SE", "se,US", "Å", ""], forKey: "atlasSOC.map.hidden")
        precondition(next.severities == [true, true, true] && next.motion == nil && next.hidden == ["SE"], "damaged values")
        print("Map settings: all checks passed")
    }
}
