import SwiftUI
import AppKit
import CoreGraphics

// Live SOC view drawn by the shared Rust core (crates/core, ta_soc_*): the screensaver's renderer,
// map, country outlines and GreyNoise feed, plus the Cloudflare Radar snapshot from this app.
// This file hands data in, shows frames and adds calm interaction: hover details, click focus,
// severity toggles, Calm/Still motion and pause. Severity colours match the core exactly.

/// Rebuilds a provider-shaped body from the parsed snapshot so the core applies its own validation.
func coreBody(_ result: RadarResult) -> Data? {
    struct Body: Encodable { let success = true; let result: RadarResult }
    return try? JSONEncoder().encode(Body(result: result))
}

enum Severity: Int, CaseIterable {
    case malicious, suspicious, benign
    var name: String { ["Malicious", "Suspicious", "Benign"][rawValue] }
    var color: Color {
        [Color(red: 235 / 255, green: 87 / 255, blue: 87 / 255),
         Color(red: 242 / 255, green: 201 / 255, blue: 76 / 255),
         Color(red: 72 / 255, green: 199 / 255, blue: 142 / 255)][rawValue]
    }
}
/// Arc motion. Realtime (screensaver-like) is the default per Robert; Calm and Still remain options.
enum Motion: UInt32, CaseIterable {
    case calm = 0, still = 1, realtime = 2
    var name: String { ["Calm", "Still", "Realtime"][Int(rawValue)] }
    /// Seconds between frames: Calm needs slow fades, Realtime moving heads, Still only the clocks.
    var frameInterval: Double { [0.125, 1, 1.0 / 15][Int(rawValue)] }
}
/// Layout theme around the shared map (ATLAS-SOC-LAYOUT-001). Classic stays the default;
/// the choice is remembered in user defaults.
enum LayoutTheme: Int, CaseIterable {
    case classic = 0, dashboard = 1, overview = 2, threats = 3
    var name: String { ["Classic", "Dashboard", "Overview", "Threats"][rawValue] }
}
let infoColor = Color(red: 116 / 255, green: 151 / 255, blue: 189 / 255)

/// Country details from the core's hover inspection (counts are received records, not unique attacks).
struct CountryInfo: Decodable, Equatable {
    struct RadarRow: Decodable, Equatable { let rank: Int; let target: String?; let value: String }
    let code: String
    let name: String
    let window_minutes: Int
    let malicious: Int
    let suspicious: Int
    let benign: Int
    let radar_rows: [RadarRow]
}

final class CoreAtlas {
    /// Frame size: 900 high; as wide as the view's shape needs (at least the standard 1440).
    private(set) var size = CGSize(width: 1440, height: 900)
    private let session = ta_soc_new()
    /// Globe view session (Task 1033); nil while the flat map is shown.
    private var globe: UnsafeMutableRawPointer?
    private var lastMask: UInt32 = 7, lastMotion: UInt32 = 2   // the controls' current choice, also handed to a new globe
    private var lastIntel = Date.distantPast
    private var handed: Date?            // receipt time of the Radar snapshot last given to the core
    private(set) var accepted = true     // false when the core rejected that snapshot
    private(set) var last: CGImage?
    private(set) var focused: Int32 = -1
    deinit { ta_soc_drop(session); if let globe { ta_globe_drop(globe) } }
    var globeOn: Bool { globe != nil }
    /// Switches between the flat map (the default) and the globe. The view remembers the choice.
    func setGlobe(_ on: Bool) {
        if on, globe == nil {
            globe = ta_globe_new()
            if let globe { ta_globe_set_options(globe, lastMask, lastMotion) }
            focused = ta_soc_focus_at(session, -1, -1)   // drop any country focus while the globe shows
        } else if !on, let g = globe {
            ta_globe_drop(g); globe = nil
            size.width = CGFloat(ta_soc_width(session))
        }
        last = nil
    }

    func setOptions(severities: [Bool], motion: Motion) {
        let mask = severities.enumerated().reduce(UInt32(0)) { $0 | ($1.element ? 1 << UInt32($1.offset) : 0) }
        ta_soc_set_options(session, mask, motion.rawValue)
        lastMask = mask; lastMotion = motion.rawValue
        if let globe { ta_globe_set_options(globe, mask, motion.rawValue) }
    }
    func setTheme(_ theme: LayoutTheme) { ta_soc_set_theme(session, UInt32(theme.rawValue)) }
    /// A city name from settings. Empty or unknown clears the marker. The text is not logged.
    func setViewerCity(_ city: String) {
        guard let session else { return }
        city.withCString { ta_soc_set_viewer_city(session, $0) }
    }
    func setRadarLayer(on: Bool, hidden: Set<String>) {
        let codes = Array(hidden.sorted().joined(separator: ",").utf8)
        codes.withUnsafeBufferPointer { ta_soc_set_radar_layer(session, on ? 1 : 0, $0.baseAddress, $0.count) }
    }
    /// Match the frame's shape to the view so the layout fills it edge to edge: the map keeps its
    /// size, the right-hand panels sit at the right edge and a top-countries column fills the rest.
    func fit(_ view: CGSize) {
        guard let session, view.width > 0, view.height > 0 else { return }
        if let globe {
            size.width = CGFloat(ta_globe_set_size(globe, UInt32(min(view.width, 16384)), UInt32(min(view.height, 16384))))
            return
        }
        // Steps of 8 px; at most 2160 (2.4:1, covers 21:9 ultrawide). Wider windows keep side margins
        // rather than an oversized countries column.
        let wanted = min(2160, UInt32((900 * view.width / view.height / 8).rounded() * 8))
        guard wanted != UInt32(size.width) else { return }
        size.width = CGFloat(ta_soc_set_width(session, max(1440, wanted)))
    }
    func toggleFocus(at point: CGPoint) { if globe == nil { focused = ta_soc_focus_at(session, Float(point.x), Float(point.y)) } }
    func clearFocus() { focused = ta_soc_focus_at(session, -1, -1) }
    func inspect(at point: CGPoint) -> CountryInfo? {
        if globe != nil { return nil }   // hover details are flat-map only
        var buffer = [UInt8](repeating: 0, count: 8192)
        let count = ta_soc_inspect(session, Float(point.x), Float(point.y), &buffer, buffer.count)
        guard count > 0 else { return nil }
        return try? JSONDecoder().decode(CountryInfo.self, from: Data(buffer[0..<count]))
    }
    /// Gives a new Radar snapshot to the core once, then renders the current frame.
    func frame(result: RadarResult?, received: Date?) -> CGImage? {
        guard let session else { return nil }
        if let result, let received, received != handed {
            handed = received
            let ms = UInt64(max(0, received.timeIntervalSince1970 * 1000))
            accepted = coreBody(result).map { body in
                body.withUnsafeBytes { raw in
                    ta_soc_set_radar(session, raw.bindMemory(to: UInt8.self).baseAddress, raw.count, ms) == 0
                }
            } ?? false
        }
        // Live OSINT cards in the right-hand column, refreshed about once a second.
        if Date().timeIntervalSince(lastIntel) >= 1 {
            lastIntel = Date()
            ta_soc_set_intel(session, OsintController.shared.rawHandle)
        }
        let pixels: UnsafePointer<UInt8>?, width: Int
        if let globe { pixels = ta_globe_frame(globe); width = Int(ta_globe_width(globe)) }
        else { pixels = ta_soc_frame(session); width = Int(ta_soc_width(session)) }
        let height = Int(ta_height())
        guard let pixels else { return nil }
        // Copy now: the core reuses its buffer on the next frame.
        guard let provider = CGDataProvider(data: Data(bytes: pixels, count: width * height * 4) as CFData)
        else { return nil }
        last = CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32,
                       bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(),
                       bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue
                                                | CGBitmapInfo.byteOrder32Big.rawValue),
                       provider: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
        return last
    }
}

/// Preferred content minimum. It is reduced so the window frame, including the title bar,
/// never exceeds the monitor work area. A non-finite or empty work area keeps the preferred size.
enum WindowMinimum {
    static let preferredWidth: CGFloat = 1000
    static let preferredHeight: CGFloat = 760
    /// Content size that fits `workWidth` x `workHeight` after `titleBarHeight` is removed.
    /// The title bar sits outside the content, so clamping to the whole visible frame would
    /// make the window taller than the work area.
    static func size(workWidth: CGFloat, workHeight: CGFloat, titleBarHeight: CGFloat = 0) -> CGSize {
        let bar = titleBarHeight.isFinite && titleBarHeight > 0 ? titleBarHeight : 0
        guard workWidth.isFinite, workHeight.isFinite, workWidth >= 1, workHeight >= 1 else {
            return CGSize(width: preferredWidth, height: preferredHeight)
        }
        let height = max(1, workHeight - bar)
        return CGSize(width: min(preferredWidth, workWidth), height: min(preferredHeight, height))
    }
    /// Height of a standard titled window's title bar, from AppKit's frame conversion.
    static func titleBarHeight() -> CGFloat {
        let frame = NSRect(x: 0, y: 0, width: 400, height: 300)
        let style: NSWindow.StyleMask = [.titled, .closable, .miniaturizable, .resizable]
        let content = NSWindow.contentRect(forFrameRect: frame, styleMask: style)
        let bar = frame.height - content.height
        return bar.isFinite && bar > 0 ? bar : 0
    }
    static func current() -> CGSize {
        guard let screen = NSApp.keyWindow?.screen ?? NSScreen.main else {
            return CGSize(width: preferredWidth, height: preferredHeight)
        }
        let area = screen.visibleFrame.size
        return size(workWidth: area.width, workHeight: area.height, titleBarHeight: titleBarHeight())
    }
}

/// Aspect-fit placement of the frame inside a view, and the inverse mapping for the mouse.
struct FrameFit {
    let scale: CGFloat, origin: CGPoint
    init(_ size: CGSize, frame: CGSize) {
        scale = min(size.width / frame.width, size.height / frame.height)
        origin = CGPoint(x: (size.width - frame.width * scale) / 2,
                         y: (size.height - frame.height * scale) / 2)
    }
    func framePoint(_ p: CGPoint) -> CGPoint { CGPoint(x: (p.x - origin.x) / scale, y: (p.y - origin.y) / scale) }
}

struct CoreAtlasView: View {
    let result: RadarResult?
    let received: Date?
    /// False in SOC fullscreen: only the map, edge to edge; settings stay as they were set.
    var showControls = true
    /// When set (compact window), the app's status and buttons share the one controls row:
    /// `leading` goes before the map options, `trailing` after them; the hint becomes a tooltip.
    var leading: AnyView? = nil
    var trailing: AnyView? = nil
    @State private var atlas = CoreAtlas()
    @State private var severities = MapSettings().severities
    @State private var motion = MapSettings().motion.flatMap(Motion.init) ?? .realtime
    @AppStorage("atlasSOC.layoutTheme") private var theme = LayoutTheme.classic
    @State private var paused = false
    @State private var globeOn = MapSettings().globe
    @State private var focused = false
    @State private var hover: CountryInfo?
    @State private var hoverAt = CGPoint.zero
    @State private var radarOn = MapSettings().radarOn
    @State private var hidden = MapSettings().hidden

    /// Cloudflare origins in provider order: code, name and the value of its largest row (never summed).
    private var origins: [(code: String, name: String, value: String)] {
        guard let rows = result?.top_0 else { return [] }
        var seen: [String: (name: String, best: Double, value: String)] = [:]
        var order: [String] = []
        for row in rows {
            let code = row.originCountryAlpha2.trimmingCharacters(in: .whitespaces).uppercased()
            let value = Double(row.value) ?? 0
            if seen[code] == nil { order.append(code) }
            if value >= (seen[code]?.best ?? -1) { seen[code] = (row.originCountryName, value, row.value) }
        }
        let unit = result?.meta.normalization.uppercased() == "PERCENTAGE" ? "%" : ""
        // Shares with two decimals like the map (display only); other units keep the provider string.
        return order.map { code in
            let entry = seen[code]!
            let shown = unit == "%" ? (entry.best > 0 && entry.best < 0.005 ? "<0.01%" : String(format: "%.2f%%", entry.best))
                                    : entry.value
            return (code: code, name: entry.name, value: shown)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if showControls { controls }
            // Calm 8 frames/s, Realtime 15 frames/s; Still or paused 1 frame/s for the clocks.
            GeometryReader { geo in
              TimelineView(.periodic(from: .now, by: paused ? 1 : motion.frameInterval)) { _ in
                let _ = atlas.fit(geo.size)
                let image = paused ? atlas.last : atlas.frame(result: result, received: received)
                // Fit and mouse mapping follow the image actually shown (a paused frame may be older).
                let fit = FrameFit(geo.size, frame: image.map { CGSize(width: $0.width, height: $0.height) } ?? atlas.size)
                    ZStack(alignment: .topLeading) {
                        if let image {
                            Image(decorative: image, scale: 1).resizable().interpolation(.high)
                                .frame(width: CGFloat(image.width) * fit.scale, height: CGFloat(image.height) * fit.scale)
                                .offset(x: fit.origin.x, y: fit.origin.y)
                        } else {
                            Text("Shared renderer unavailable. No data shown.").foregroundStyle(.secondary)
                        }
                        if let hover {
                            CountryCard(info: hover, focused: focused)
                                .offset(x: min(hoverAt.x + 16, max(0, geo.size.width - 300)),
                                        y: min(hoverAt.y + 16, max(0, geo.size.height - 190)))
                                .allowsHitTesting(false)
                        }
                    }
                    .contentShape(Rectangle())
                    .onContinuousHover { phase in
                        switch phase {
                        case .active(let location):
                            hoverAt = location
                            let info = atlas.inspect(at: fit.framePoint(location))
                            if info != hover { hover = info }
                        case .ended:
                            hover = nil
                        }
                    }
                    .onTapGesture { location in
                        atlas.toggleFocus(at: fit.framePoint(location))
                        focused = atlas.focused >= 0
                    }
                }
            }
            .onAppear { atlas.setViewerCity(OsintController.shared.viewerCity) }
            .onReceive(NotificationCenter.default.publisher(for: OsintController.viewerCityChanged)) { _ in
                atlas.setViewerCity(OsintController.shared.viewerCity)
            }
            if showControls && !atlas.accepted {
                Text("Shared core rejected the latest Radar snapshot; earlier core data, if any, is kept.")
                    .font(.caption).foregroundStyle(.orange)
            }
        }
        .onAppear {
            atlas.setOptions(severities: severities, motion: motion)
            atlas.setTheme(theme)
            atlas.setRadarLayer(on: radarOn, hidden: hidden)
            atlas.setGlobe(globeOn)
        }
        .onChange(of: theme) { _, value in atlas.setTheme(value) }
        .onChange(of: globeOn) { _, value in MapSettings().globe = value }
        .onChange(of: radarOn) { _, value in MapSettings().radarOn = value; atlas.setRadarLayer(on: value, hidden: hidden) }
        .onChange(of: hidden) { _, value in MapSettings().hidden = value; atlas.setRadarLayer(on: radarOn, hidden: value) }
        .onChange(of: severities) { _, value in MapSettings().severities = value; atlas.setOptions(severities: value, motion: motion) }
        .onChange(of: motion) { _, value in MapSettings().motion = value.rawValue; atlas.setOptions(severities: severities, motion: value) }
    }

    /// One row when it fits; on narrower windows (e.g. a 1440-point laptop screen) the same controls
    /// wrap onto two rows instead of truncating labels or pushing the window content off screen.
    private var controls: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                if let leading { leading; Divider().frame(height: 18) }
                viewControls
                Divider().frame(height: 18)
                layerControls
                Spacer(minLength: 10)
                trailingControls
            }
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    if let leading { leading; Divider().frame(height: 18) }
                    viewControls
                    Spacer(minLength: 0)
                }
                HStack(spacing: 10) {
                    layerControls
                    Spacer(minLength: 10)
                    trailingControls
                }
            }
        }
        .help(trailing == nil ? "" : "Hover the map for details · click a country to focus")
    }

    /// Severity filters, motion and pause.
    @ViewBuilder private var viewControls: some View {
        ForEach(Severity.allCases, id: \.rawValue) { severity in
            Toggle(isOn: $severities[severity.rawValue]) {
                HStack(spacing: 5) {
                    Circle().fill(severity.color).frame(width: 9, height: 9)
                    Text(severity.name)
                }
            }
            .toggleStyle(.button)
            .fixedSize()
        }
        Divider().frame(height: 18)
        Picker("Motion", selection: $motion) {
            ForEach(Motion.allCases, id: \.rawValue) { Text($0.name).tag($0) }
        }
        .pickerStyle(.segmented).frame(width: 230).labelsHidden()
        .help("Realtime (default): up to 40 arcs/s as records arrive. Calm: few slow arcs. Still: no arcs.")
        Button(paused ? "Resume" : "Pause") { paused.toggle() }.fixedSize()
        Button(globeOn ? "Flat map" : "Globe") { globeOn.toggle(); atlas.setGlobe(globeOn); hover = nil; focused = false }
            .keyboardShortcut("g", modifiers: [])
            .fixedSize()
            .help("Switch between the flat map and the rotating globe (G). The flat map is the default; severity and motion settings apply to both; hover and click work on the flat map only.")
    }

    /// Layout, Cloudflare layer, countries, focus and fullscreen.
    @ViewBuilder private var layerControls: some View {
        Picker("Layout", selection: $theme) {
            ForEach(LayoutTheme.allCases, id: \.rawValue) { Text($0.name).tag($0) }
        }
        .pickerStyle(.segmented).frame(width: 320).labelsHidden()
        .help("Classic (default), Dashboard, Overview or Threats layout. Overview and Threats show widgets from the optional OSINT sources; Threats puts the highest threats first, with the map as a widget. Same map and data; remembered between launches.")
        Divider().frame(height: 18)
        Toggle(isOn: $radarOn) {
            HStack(spacing: 5) {
                Image(systemName: "circle.circle").foregroundStyle(infoColor)
                Text("Cloudflare")
            }
        }
        .toggleStyle(.button)
        .fixedSize()
        .help("Show or hide the whole Cloudflare Radar icon layer")
        Menu("Countries (\(origins.count - hidden.intersection(origins.map(\.code)).count)/\(origins.count))") {
            Button("Show all") { hidden.removeAll() }
            Button("Hide all") { hidden = Set(origins.map(\.code)) }
            Divider()
            ForEach(origins, id: \.code) { origin in
                Toggle("\(origin.code)  \(origin.name)  \(origin.value)", isOn: Binding(
                    get: { !hidden.contains(origin.code) },
                    set: { visible in if visible { hidden.remove(origin.code) } else { hidden.insert(origin.code) } }))
            }
        }
        .fixedSize()
        .disabled(!radarOn || origins.isEmpty)
        .help("Show or hide individual Cloudflare origin countries (their targets follow)")
        if focused {
            Button("Clear focus") { atlas.clearFocus(); focused = false }.fixedSize()
        }
        Button {
            NSApp.keyWindow?.toggleFullScreen(nil)
        } label: { Label("SOC fullscreen", systemImage: "arrow.up.left.and.arrow.down.right") }
        .fixedSize()
        .help("Map only, edge to edge. Esc or ⌃⌘F returns to these controls.")
    }

    @ViewBuilder private var trailingControls: some View {
        if let trailing {
            if paused { Text("PAUSED").font(.caption).foregroundStyle(.secondary).fixedSize() }
            trailing
        } else {
            Text(paused ? "PAUSED · live feed keeps running" : "Hover for details · click a country to focus").lineLimit(1)
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct CountryCard: View {
    let info: CountryInfo
    let focused: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("\(info.name) (\(info.code))").font(.headline)
            Text("GreyNoise, last \(info.window_minutes) min · received records, not unique attacks")
                .font(.caption2).foregroundStyle(.secondary)
            HStack(spacing: 12) {
                count(info.malicious, .malicious)
                count(info.suspicious, .suspicious)
                count(info.benign, .benign)
            }
            if info.radar_rows.isEmpty {
                Text("Cloudflare Radar: no top row for this origin").font(.caption).foregroundStyle(infoColor)
            } else {
                Text("Cloudflare Radar (aggregate, as origin)").font(.caption).foregroundStyle(infoColor)
                ForEach(info.radar_rows, id: \.rank) { row in
                    Text("#\(row.rank) → \(row.target ?? "target not supplied") · \(row.value)")
                        .font(.caption.monospaced()).foregroundStyle(infoColor)
                }
            }
            Text(focused ? "Click to switch focus; click the focused country to clear" : "Click to focus this country")
                .font(.caption2).foregroundStyle(.secondary)
        }
        .padding(10)
        .frame(width: 280, alignment: .leading)
        .background(Color(red: 10 / 255, green: 23 / 255, blue: 36 / 255).opacity(0.94))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(infoColor.opacity(0.5)))
    }
    private func count(_ value: Int, _ severity: Severity) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("\(value)").font(.title3.monospacedDigit()).foregroundStyle(severity.color)
            Text(severity.name).font(.caption2).foregroundStyle(.secondary)
        }
    }
}
