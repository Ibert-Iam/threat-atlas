import AppKit
// Run: xcrun swiftc -parse-as-library KeepScreenOn.swift KeepScreenOnTests.swift -o /private/tmp/keep-screen-on-tests && /private/tmp/keep-screen-on-tests
// Asks macOS (pmset) whether this process holds a display request in each state. Opens no window, changes no setting.
@main
struct KeepScreenOnTests {
    static func held() -> Bool {
        let task = Process(), pipe = Pipe()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
        task.arguments = ["-g", "assertions"]; task.standardOutput = pipe
        try! task.run()
        let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        task.waitUntilExit()
        let pid = "pid \(ProcessInfo.processInfo.processIdentifier)("
        return text.split(separator: "\n").contains { $0.contains(pid) && $0.contains("PreventUserIdleDisplaySleep") }
    }
    @MainActor static func main() {
        let suite = "atlassoc.keep-screen-on.tests", defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        defer { defaults.removePersistentDomain(forName: suite) }
        let keep = KeepScreenOn(defaults: defaults)
        func check(_ want: Bool, _ what: String) {
            precondition(keep.active == want && held() == want, what)
        }
        precondition(!keep.on, "off by default")
        keep.setVisible(true); check(false, "visible but off")
        keep.on = true; check(true, "on and visible")
        keep.on = true; check(true, "setting it again keeps one request")
        keep.setVisible(false); check(false, "released when hidden")
        keep.setVisible(true); check(true, "back when visible again")
        precondition(KeepScreenOn(defaults: defaults).on, "remembered")
        keep.windowChanged(nil); check(false, "released when the window is gone")
        keep.setVisible(true); keep.on = false; check(false, "released when turned off")
        print("Keep screen on: all checks passed")
    }
}
