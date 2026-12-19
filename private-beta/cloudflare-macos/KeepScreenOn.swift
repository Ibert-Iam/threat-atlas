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
    /// SOC windows that can be seen now. Command-N opens a second one; any visible window counts.
    private var visible = Set<ObjectIdentifier>()
    private var activity: NSObjectProtocol?
    @Published var on: Bool { didSet { defaults.set(on, forKey: Self.key); apply() } }
    var active: Bool { activity != nil }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        on = defaults.bool(forKey: Self.key)
    }
    /// Call when a SOC window is found or changes visibility.
    func windowChanged(_ window: NSWindow) { setVisible(ObjectIdentifier(window), window.occlusionState.contains(.visible)) }
    func windowClosed(_ window: NSWindow) { setVisible(ObjectIdentifier(window), false) }
    func setVisible(_ window: ObjectIdentifier, _ value: Bool) {
        if value { visible.insert(window) } else { visible.remove(window) }
        apply()
    }

    private func apply() {
        if on && !visible.isEmpty {
            guard activity == nil else { return }
            activity = ProcessInfo.processInfo.beginActivity(options: [.idleDisplaySleepDisabled, .idleSystemSleepDisabled],
                                                             reason: "AtlasSOC is set to keep the screen on")
        } else if let current = activity {
            ProcessInfo.processInfo.endActivity(current)
            activity = nil
        }
    }
}
