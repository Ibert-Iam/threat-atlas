import AppKit

/// "Keep the screen on while AtlasSOC is open" (off by default). While it is on and the SOC window is visible, macOS
/// does not start the screensaver or turn the display off by itself. Hidden, minimised, fully covered or closed
/// windows do not count, and locking by hand always works. No system setting is changed: macOS drops the request when
/// it is ended or the app quits.
@MainActor
final class KeepScreenOn: ObservableObject {
    static let shared = KeepScreenOn()
    static let key = "atlasSOC.keepScreenOn"
    private let defaults: UserDefaults
    private var visible = false
    private var activity: NSObjectProtocol?
    @Published var on: Bool { didSet { defaults.set(on, forKey: Self.key); apply() } }
    var active: Bool { activity != nil }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        on = defaults.bool(forKey: Self.key)
    }
    /// Call when the SOC window is found, closes or changes visibility.
    func windowChanged(_ window: NSWindow?) { setVisible(window?.occlusionState.contains(.visible) ?? false) }
    func setVisible(_ value: Bool) { visible = value; apply() }

    private func apply() {
        if on && visible {
            guard activity == nil else { return }
            activity = ProcessInfo.processInfo.beginActivity(options: [.idleDisplaySleepDisabled, .idleSystemSleepDisabled],
                                                             reason: "AtlasSOC is set to keep the screen on")
        } else if let current = activity {
            ProcessInfo.processInfo.endActivity(current)
            activity = nil
        }
    }
}
