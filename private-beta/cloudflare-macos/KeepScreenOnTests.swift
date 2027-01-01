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
        let objects = [NSObject(), NSObject()], a = ObjectIdentifier(objects[0]), b = ObjectIdentifier(objects[1])
        defer { withExtendedLifetime(objects) {} }
        func check(_ want: Bool, _ what: String) {
            precondition(keep.active == want && held() == want, what)
        }
        precondition(!keep.on, "off by default")
        keep.setVisible(a, true); check(false, "visible but off")
        keep.on = true; check(true, "on and visible")
        keep.on = true; check(true, "setting it again keeps one request")
        keep.setVisible(a, false); check(false, "released when hidden")
        keep.setVisible(a, true); check(true, "back when visible again")
        precondition(KeepScreenOn(defaults: defaults).on, "remembered")
        keep.setVisible(b, true); keep.setVisible(b, false); check(true, "closing a second window keeps it for the first")
        keep.setVisible(a, false); check(false, "released when the last window is gone")
        keep.setVisible(a, true); keep.on = false; check(false, "released when turned off")
        print("Keep screen on: all checks passed")
    }
}
