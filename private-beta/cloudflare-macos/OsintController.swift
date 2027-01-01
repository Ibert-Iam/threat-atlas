import Foundation
import AppKit

/// One data source as described by the shared core.
struct OsintSource: Identifiable, Decodable, Equatable {
    let id: String
    let name: String
    let licence: String
    let attribution: String
    let min_minutes: Int
    let requires_key: Bool
    let default_on: Bool
    /// True for sources that act on an address or domain the user copied.
    let clipboard: Bool
    /// One sentence: what this source tells you.
    let what: String
}

/// The user'"'"'s own API keys, kept in the macOS Keychain (never in a file, preference or log).
enum OsintKeys {
    private static let service = "ThreatAtlas.OSINT"
    /// Keychain account name per source id. Several sources of one provider share a key.
    static func account(_ id: String) -> String {
        switch id {
        case "alienvault-otx": return "otx"
        case "threatfox", "urlhaus": return "abusech"
        case "cert-watch": return "certspotter"
        case "abuseipdb": return "abuseipdb"
        case "cert-spotter": return "certspotter"
        default: return id
        }
    }
    private static func query(_ id: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: account(id)]
    }
    static func read(_ id: String) -> String? {
        var q = query(id)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &value) == errSecSuccess,
              let data = value as? Data, let key = String(data: data, encoding: .utf8) else { return nil }
        return key.trimmingCharacters(in: .whitespacesAndNewlines)
    }
    static func exists(_ id: String) -> Bool {
        var q = query(id)
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
    }
    /// The shared core's rule for a key, without the whitespace around it.
    static func usable(_ key: String) -> Bool {
        let bytes = Array(key.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        return ta_osint_key_ok(bytes, bytes.count) == 1
    }
    @discardableResult static func save(_ id: String, key: String) -> Bool {
        guard usable(key) else { return false }
        let data = Data(key.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        let status = SecItemUpdate(query(id) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var q = query(id)
            q[kSecValueData as String] = data
            return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
        }
        return status == errSecSuccess
    }
    static func remove(_ id: String) { SecItemDelete(query(id) as CFDictionary) }
}

/// Owns the shared OSINT worker. A source that is switched off makes no request at all; the worker
/// itself checks the switch before every request.
final class OsintController: ObservableObject {
    static let shared = OsintController()
    private static let defaultsKey = "atlassoc.enabledSources"
    private static let watchKey = "atlassoc.watchDomains"
    /// Domains the user watches in the certificate logs (at most 10, own domains only).
    @Published private(set) var watchDomains: [String] = UserDefaults.standard.stringArray(forKey: "atlassoc.watchDomains") ?? []
    /// City name for the map marker. Stored in settings.json, never logged.
    @Published private(set) var viewerCity: String = ""
    static let viewerCityChanged = Notification.Name("atlasSOC.viewerCityChanged")
    /// Screensaver focus. Empty means every arc. A country name or code is stored in settings.json and is not logged.
    @Published private(set) var saverFocus: String = ""

    @Published private(set) var sources: [OsintSource] = []
    @Published private(set) var enabled: Set<String> = []
    /// Bumped by a timer so the status lines in Settings stay current.
    @Published private(set) var tick = 0
    /// Which keyed sources currently have a key in the Keychain (the key itself is never published).
    @Published private(set) var keyed: Set<String> = []
    private var timer: Timer?
    private var handle: UnsafeMutableRawPointer?

    private init() {
        sources = Self.loadSources()
        if let saved = UserDefaults.standard.array(forKey: Self.defaultsKey) as? [String] {
            let known = Set(sources.map(\.id))
            enabled = Set(saved).intersection(known)
        } else {
            enabled = Set(sources.filter(\.default_on).map(\.id))
        }
        viewerCity = Self.loadViewerCity()
        saverFocus = Self.loadSaverFocus()
    }

    private static func settingsFile() -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ThreatAtlasPrivateRadar/settings.json")
    }

    private static func loadViewerCity() -> String {
        guard let data = try? Data(contentsOf: settingsFile()), data.count <= 16384,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let city = object["viewer_city"] as? String else { return "" }
        return String(city.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
    }

    /// Saves the city name into settings.json and tells the map. Blank clears the marker.
    func setViewerCity(_ text: String) {
        let city = String(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
        viewerCity = city
        saveViewerCity(city)
        NotificationCenter.default.post(name: Self.viewerCityChanged, object: nil)
    }

    private func saveViewerCity(_ city: String) {
        let manager = FileManager.default
        let file = Self.settingsFile()
        let root = file.deletingLastPathComponent()
        var object: [String: Any] = [:]
        if manager.fileExists(atPath: file.path) {
            guard let existing = try? Data(contentsOf: file), existing.count <= 16384,
                  let parsed = try? JSONSerialization.jsonObject(with: existing) as? [String: Any] else { return }
            object = parsed
        }
        if city.isEmpty { object.removeValue(forKey: "viewer_city") } else { object["viewer_city"] = city }
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              data.count <= 16384 else { return }
        try? manager.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temporary = root.appendingPathComponent(".settings-\(getpid()).tmp")
        try? manager.removeItem(at: temporary)
        guard manager.createFile(atPath: temporary.path, contents: data, attributes: [.posixPermissions: 0o600]) else { return }
        if rename(temporary.path, file.path) != 0 { try? manager.removeItem(at: temporary) }
    }

    private static func loadSaverFocus() -> String {
        guard let data = try? Data(contentsOf: settingsFile()), data.count <= 16384,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let focus = object["saver_focus"] as? String else { return "" }
        let trimmed = focus.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.compare("all", options: .caseInsensitive) == .orderedSame || trimmed.count > 64 { return "" }
        return trimmed
    }

    /// Saves the screensaver focus into settings.json. Blank, the word all, or more than 64 characters shows every arc.
    /// Returns false when the file could not be written. The shown value changes only after a successful write.
    @discardableResult
    func setSaverFocus(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let focus = (trimmed.compare("all", options: .caseInsensitive) == .orderedSame || trimmed.count > 64) ? "" : trimmed
        guard saveSaverFocus(focus) else { return false }
        saverFocus = focus
        return true
    }

    private func saveSaverFocus(_ focus: String) -> Bool {
        let manager = FileManager.default
        let file = Self.settingsFile()
        let root = file.deletingLastPathComponent()
        var object: [String: Any] = [:]
        if manager.fileExists(atPath: file.path) {
            guard let existing = try? Data(contentsOf: file), existing.count <= 16384,
                  let parsed = try? JSONSerialization.jsonObject(with: existing) as? [String: Any] else { return false }
            object = parsed
        }
        if focus.isEmpty { object.removeValue(forKey: "saver_focus") } else { object["saver_focus"] = focus }
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              data.count <= 16384 else { return false }
        try? manager.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let temporary = root.appendingPathComponent(".settings-\(getpid()).tmp")
        try? manager.removeItem(at: temporary)
        guard manager.createFile(atPath: temporary.path, contents: data, attributes: [.posixPermissions: 0o600]) else { return false }
        if rename(temporary.path, file.path) != 0 {
            try? manager.removeItem(at: temporary)
            return false
        }
        return true
    }

    private static func loadSources() -> [OsintSource] {
        let needed = ta_osint_sources(nil, 0)
        var buffer = [UInt8](repeating: 0, count: needed)
        let written = ta_osint_sources(&buffer, needed)
        guard written == needed,
              let list = try? JSONDecoder().decode([OsintSource].self, from: Data(buffer)) else { return [] }
        return list
    }

    private func json() -> String {
        let data = (try? JSONSerialization.data(withJSONObject: enabled.sorted())) ?? Data("[]".utf8)
        return String(decoding: data, as: UTF8.self)
    }

    /// Non-secret, read-only settings contract consumed by the shared saver core.
    /// Called only once the existing licence gate has allowed this controller to start.
    /// Other fields already in the file (for example `saver_dismiss`) are kept; only the two OSINT fields are
    /// replaced. The folder is user-only (0700) and the file 0600: it holds no secrets, but watched domains are
    /// the user's own business.
    private func saveSaverSettings() {
        let manager = FileManager.default
        let root = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ThreatAtlasPrivateRadar", isDirectory: true)
        let file = root.appendingPathComponent("settings.json")
        var object: [String: Any] = [:]
        if manager.fileExists(atPath: file.path) {
            // An unreadable, oversized or corrupt file is left as it is rather than replaced by two fields.
            guard let existing = try? Data(contentsOf: file), existing.count <= 16384,
                  let parsed = try? JSONSerialization.jsonObject(with: existing) as? [String: Any] else {
                NSLog("Threat Atlas: screensaver settings file could not be read; left unchanged")
                return
            }
            object = parsed
        }
        object["enabled_sources"] = enabled.sorted()
        object["watch_domains"] = watchDomains
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              data.count <= 16384 else { return }
        do {
            try manager.createDirectory(at: root, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
            try manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
            // Created 0600 from the start, then renamed over the old file, so the domains are never world-readable.
            let temporary = root.appendingPathComponent(".settings-\(getpid()).tmp")
            try? manager.removeItem(at: temporary)
            guard manager.createFile(atPath: temporary.path, contents: data,
                                     attributes: [.posixPermissions: 0o600]) else {
                throw CocoaError(.fileWriteUnknown)
            }
            guard rename(temporary.path, file.path) == 0 else {
                try? manager.removeItem(at: temporary)
                throw CocoaError(.fileWriteUnknown)
            }
        } catch {
            // No credentials or provider data enter this file or diagnostic path.
            NSLog("Threat Atlas: could not save screensaver source settings")
        }
    }

    /// Starts the worker. Call only after the licence was accepted (the app's consent gate).
    func start() {
        guard handle == nil else { return }
        saveSaverSettings()
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ThreatAtlasPrivateRadar/osint", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        handle = ta_osint_start(base.path, json())
        pushKeys()
        pushWatch()
    }

    /// Hands every stored key to the worker, which keeps it in memory only.
    func pushKeys() {
        var have: Set<String> = []
        for source in sources where source.requires_key {
            // An older version could save a key that the core refuses; show it as missing so the user can add it again.
            guard let key = OsintKeys.read(source.id), OsintKeys.usable(key) else { continue }
            have.insert(source.id)
            if let handle { _ = ta_osint_set_key(handle, source.id, key) }
        }
        keyed = have
    }

    private func pushWatch() {
        guard let handle else { return }
        let data = (try? JSONSerialization.data(withJSONObject: watchDomains)) ?? Data("[]".utf8)
        _ = ta_osint_set_watch(handle, String(decoding: data, as: UTF8.self))
    }

    /// Saves the watched domains (comma or space separated, at most 10) and hands them to the worker.
    func setWatch(_ text: String) {
        let parts = text.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map { String($0).lowercased() }
        watchDomains = Array(parts.prefix(10))
        UserDefaults.standard.set(watchDomains, forKey: Self.watchKey)
        pushWatch()
        if handle != nil { saveSaverSettings() }
    }

    /// Queues the click-only AbuseIPDB check. Returns false when refused.
    func lookupAbuse(_ ip: String) -> Bool {
        guard let handle, isOn("abuseipdb") else { return false }
        return ta_osint_lookup_abuse(handle, ip) == 0
    }

    func setKey(_ id: String, _ key: String) {
        guard OsintKeys.save(id, key: key) else { return }
        pushKeys()
    }

    func removeKey(_ id: String) {
        OsintKeys.remove(id)
        if let handle { _ = ta_osint_set_key(handle, id, nil) }
        keyed.remove(id)
    }

    func startTicking() {
        guard timer == nil else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.tick += 1 }
    }

    func stopTicking() { timer?.invalidate(); timer = nil }

    /// One line: what has arrived and when. Empty text when the source is off.
    func status(_ source: OsintSource) -> String {
        guard isOn(source.id) else { return "Off: no requests are made." }
        guard let handle else { return "Starting..." }
        let needed = ta_osint_status(handle, source.id, nil, 0)
        guard needed > 0 else { return "" }
        var buffer = [UInt8](repeating: 0, count: needed)
        let written = ta_osint_status(handle, source.id, &buffer, needed)
        return String(decoding: buffer.prefix(min(written, needed)), as: UTF8.self)
    }

    /// The worker handle for the C interface (nil until `start`).
    var rawHandle: UnsafeMutableRawPointer? { handle }

    func isOn(_ id: String) -> Bool { enabled.contains(id) }

    func set(_ id: String, on: Bool) {
        if on { enabled.insert(id) } else { enabled.remove(id) }
        UserDefaults.standard.set(enabled.sorted(), forKey: Self.defaultsKey)
        if let handle { ta_osint_set_enabled(handle, json()); saveSaverSettings() }
    }

    func refresh() { if let handle { ta_osint_refresh(handle) } }

    static func clipboardText() -> String {
        String((NSPasteboard.general.string(forType: .string) ?? "").prefix(300))
    }

    /// Text page for one source. Reads the clipboard only for the sources that check a copied item.
    func page(_ source: OsintSource) -> String {
        guard isOn(source.id) else {
            return "\(source.name) is turned off, so it makes no requests. Turn it on in Settings."
        }
        guard let handle else { return "The data worker has not started yet." }
        let clip = source.clipboard ? Self.clipboardText() : ""
        let needed = ta_osint_page(handle, source.id, clip, nil, 0)
        guard needed > 0 else { return "No data." }
        var buffer = [UInt8](repeating: 0, count: needed)
        let written = ta_osint_page(handle, source.id, clip, &buffer, needed)
        return String(decoding: buffer.prefix(min(written, needed)), as: UTF8.self)
    }

    /// Queues the click-only InternetDB lookup. Returns false when refused.
    func lookup(_ ip: String) -> Bool {
        guard let handle, isOn("shodan-internetdb") else { return false }
        return ta_osint_lookup(handle, ip) == 0
    }

    deinit { if let handle { ta_osint_drop(handle) } }
}
