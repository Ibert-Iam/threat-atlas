import Foundation

/// The map controls, remembered between launches: a SOC screen is set up once and then starts the same way at every
/// login. Pause and a clicked country are momentary and start cleared. A damaged value falls back to its default.
struct MapSettings {
    var defaults: UserDefaults = .standard
    private func key(_ name: String) -> String { "atlasSOC.map." + name }

    /// Malicious, suspicious, benign.
    var severities: [Bool] {
        get {
            guard let saved = defaults.array(forKey: key("severities")) as? [Bool], saved.count == 3 else { return [true, true, true] }
            return saved
        }
        nonmutating set { defaults.set(newValue, forKey: key("severities")) }
    }
    /// Raw value of `Motion`; nil when nothing valid was saved.
    var motion: UInt32? {
        get { (defaults.object(forKey: key("motion")) as? Int).flatMap { UInt32(exactly: $0) } }
        nonmutating set { defaults.set(newValue.map { Int($0) }, forKey: key("motion")) }
    }
    var radarOn: Bool {
        get { defaults.object(forKey: key("radarOn")) as? Bool ?? true }
        nonmutating set { defaults.set(newValue, forKey: key("radarOn")) }
    }
    /// Country codes hidden from the Cloudflare layer.
    var hidden: Set<String> {
        get {
            let saved = defaults.stringArray(forKey: key("hidden")) ?? []
            return Set(saved.filter { $0.utf8.count == 2 && $0.utf8.allSatisfy { (65...90).contains($0) } })
        }
        nonmutating set { defaults.set(newValue.sorted(), forKey: key("hidden")) }
    }
    var globe: Bool {
        get { defaults.bool(forKey: key("globe")) }
        nonmutating set { defaults.set(newValue, forKey: key("globe")) }
    }
    /// False while the table is chosen instead of the map.
    var showMap: Bool {
        get { defaults.object(forKey: key("showMap")) as? Bool ?? true }
        nonmutating set { defaults.set(newValue, forKey: key("showMap")) }
    }
    var fullScreen: Bool { defaults.bool(forKey: key("fullScreen")) }

    @MainActor private static var fullScreenWindows = Set<ObjectIdentifier>()
    /// Remembers full screen while any window is in it, so a second window cannot clear it for the SOC screen.
    /// A window that is closing has left the set already, so AppKit's exit notice for it changes nothing.
    @MainActor func window(_ window: ObjectIdentifier, isFullScreen: Bool) {
        if isFullScreen { Self.fullScreenWindows.insert(window) } else if Self.fullScreenWindows.remove(window) == nil { return }
        defaults.set(!Self.fullScreenWindows.isEmpty, forKey: key("fullScreen"))
    }
    /// A normal window is in use after the start, so full screen is remembered only if another window is in it.
    @MainActor func openedNormally() { defaults.set(!Self.fullScreenWindows.isEmpty, forKey: key("fullScreen")) }
    /// A closed window no longer counts. The saved value stays: closing the window or quitting is not leaving full screen.
    @MainActor func windowClosed(_ window: ObjectIdentifier) { Self.fullScreenWindows.remove(window) }

    @MainActor private static var restored = false
    /// True once per launch when the app was last used in full screen, so a second window opens as a normal window.
    @MainActor func takeFullScreenRestore() -> Bool {
        defer { Self.restored = true }
        return !Self.restored && fullScreen
    }
}
