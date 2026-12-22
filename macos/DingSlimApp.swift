import Cocoa
import Foundation

// DingSlim Native macOS Menu-Bar Companion (AppKit, zero Electron, zero external dependencies)
// Manages the bundled Python 3.9+ DingSlim HTTP engine on 127.0.0.1:18875.

final class DingSlimDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var statusMenuItem: NSMenuItem!
    private var diskMenuItem: NSMenuItem!
    private var loginMenuItem: NSMenuItem!
    private var serverProcess: Process?
    private var activeURL: URL = URL(string: "http://127.0.0.1:18875")!
    private var refreshTimer: Timer?
    private var isTerminating = false
    private var isCheckingUpdates = false
    private var restartCount = 0
    private let maxRestarts = 3

    private var requestedPort: String {
        if let env = ProcessInfo.processInfo.environment["DINGSLIM_PORT"], !env.isEmpty {
            return env
        }
        return "18875"
    }

    private var defaultURL: URL {
        URL(string: "http://127.0.0.1:\(requestedPort)") ?? URL(string: "http://127.0.0.1:18875")!
    }

    private var dataDir: String {
        if let env = ProcessInfo.processInfo.environment["DINGSLIM_DATA_DIR"], !env.isEmpty {
            return env
        }
        if let env = ProcessInfo.processInfo.environment["DINGSLIM_HOME"], !env.isEmpty {
            return env
        }
        return (NSHomeDirectory() as NSString).appendingPathComponent("Library/Application Support/DingSlim")
    }

    private var stateFilePath: String {
        (dataDir as NSString).appendingPathComponent("server.json")
    }

    private var launchAgentPath: String {
        (NSHomeDirectory() as NSString).appendingPathComponent("Library/LaunchAgents/dev.dingkit.dingslim.plist")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        activeURL = defaultURL
        setupMenuBar()
        refreshDiskSummary()
        ensureBackend(openBrowser: ProcessInfo.processInfo.environment["DINGSLIM_NO_OPEN"] != "1")
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 180, repeats: true) { [weak self] _ in
            self?.refreshStatus()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        isTerminating = true
        refreshTimer?.invalidate()
        guard let proc = serverProcess, proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(2.0)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshDiskSummary()
        refreshStatus()
    }

    private func setupMenuBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = statusItem.button {
            if let img = NSImage(systemSymbolName: "internaldrive", accessibilityDescription: "DingSlim") {
                img.isTemplate = true
                btn.image = img
            } else {
                btn.title = "DS"
            }
            btn.toolTip = "DingSlim — Disk Doctor & Safe Mover"
        }

        let menu = NSMenu()
        menu.delegate = self

        statusMenuItem = NSMenuItem(title: "DingSlim: Starting…", action: nil, keyEquivalent: "")
        statusMenuItem.isEnabled = false
        menu.addItem(statusMenuItem)

        diskMenuItem = NSMenuItem(title: "System SSD: --", action: nil, keyEquivalent: "")
        diskMenuItem.isEnabled = false
        menu.addItem(diskMenuItem)

        menu.addItem(NSMenuItem.separator())

        let openItem = NSMenuItem(title: "Open DingSlim", action: #selector(openDingSlim), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)

        let scanItem = NSMenuItem(title: "Quick Disk Scan", action: #selector(quickDiskScan), keyEquivalent: "r")
        scanItem.target = self
        menu.addItem(scanItem)

        menu.addItem(NSMenuItem.separator())

        let dataItem = NSMenuItem(title: "Open Local Data Folder", action: #selector(openDataFolder), keyEquivalent: "")
        dataItem.target = self
        menu.addItem(dataItem)

        loginMenuItem = NSMenuItem(title: "Launch at Login", action: #selector(toggleLaunchAtLogin), keyEquivalent: "")
        loginMenuItem.target = self
        loginMenuItem.state = FileManager.default.fileExists(atPath: launchAgentPath) ? .on : .off
        menu.addItem(loginMenuItem)

        let updateItem = NSMenuItem(title: "Check for Updates…", action: #selector(checkForUpdates), keyEquivalent: "")
        updateItem.target = self
        menu.addItem(updateItem)

        menu.addItem(NSMenuItem.separator())

        let quitItem = NSMenuItem(title: "Quit DingSlim", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
    }

    private func isUsablePython3(_ path: String) -> Bool {
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: path) else { return false }
        if path == "/usr/bin/python3" {
            let check = Process()
            check.executableURL = URL(fileURLWithPath: "/usr/bin/xcode-select")
            check.arguments = ["-p"]
            check.standardOutput = FileHandle.nullDevice
            check.standardError = FileHandle.nullDevice
            do {
                try check.run()
                check.waitUntilExit()
                if check.terminationStatus != 0 { return false }
            } catch {
                return false
            }
        }
        let probe = Process()
        probe.executableURL = URL(fileURLWithPath: path)
        probe.arguments = ["-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"]
        probe.standardOutput = FileHandle.nullDevice
        probe.standardError = FileHandle.nullDevice
        do {
            try probe.run()
            probe.waitUntilExit()
            return probe.terminationStatus == 0
        } catch {
            return false
        }
    }

    private func resolvePythonExecutable() -> String? {
        var candidates: [String] = []
        if let custom = ProcessInfo.processInfo.environment["DINGSLIM_PYTHON"], !custom.isEmpty {
            candidates.append(custom)
        }
        candidates.append(contentsOf: [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
            "/usr/bin/python3",
        ])
        for path in candidates {
            if isUsablePython3(path) {
                return path
            }
        }
        return nil
    }

    private func showMissingPythonAlert() {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Python 3.9+ Required"
        alert.informativeText = "DingSlim uses Python 3.9+ (standard library only, zero pip packages).\n\nInstall Python via Homebrew (`brew install python`) or Apple Command Line Tools (`xcode-select --install`), then relaunch DingSlim."
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    private func readRecordedURL() -> URL? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: stateFilePath)),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let urlStr = obj["url"] as? String,
              let url = URL(string: urlStr) else {
            return nil
        }
        return url
    }

    private func checkHealth(url: URL) -> [String: Any]? {
        let sem = DispatchSemaphore(value: 0)
        var result: [String: Any]?
        var req = URLRequest(url: url.appendingPathComponent("api/health"))
        req.timeoutInterval = 1.5
        URLSession.shared.dataTask(with: req) { data, _, _ in
            if let data = data,
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               (obj["app"] as? String) == "DingSlim" {
                result = obj
            }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 2.0)
        return result
    }

    private func ensureBackend(openBrowser: Bool) {
        let fallbackURL = self.defaultURL
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let probeCandidates = [self.readRecordedURL(), fallbackURL].compactMap { $0 }
            for candidate in probeCandidates {
                if let health = self.checkHealth(url: candidate) {
                    DispatchQueue.main.async {
                        self.activeURL = candidate
                        self.restartCount = 0
                        self.applyHealthToMenu(health, url: candidate)
                        if openBrowser { NSWorkspace.shared.open(candidate) }
                    }
                    return
                }
            }

            DispatchQueue.main.sync {
                self.spawnBackendOnMain()
            }

            for _ in 0..<100 {
                let liveURL = self.readRecordedURL() ?? fallbackURL
                if let health = self.checkHealth(url: liveURL) {
                    DispatchQueue.main.async {
                        self.activeURL = liveURL
                        self.restartCount = 0
                        self.applyHealthToMenu(health, url: liveURL)
                        if openBrowser { NSWorkspace.shared.open(liveURL) }
                    }
                    return
                }
                var running = false
                DispatchQueue.main.sync {
                    running = self.serverProcess?.isRunning ?? false
                }
                if !running {
                    break
                }
                Thread.sleep(forTimeInterval: 0.1)
            }
            DispatchQueue.main.async {
                self.statusMenuItem.title = "DingSlim: Failed to start (check logs)"
            }
        }
    }

    private func spawnBackendOnMain() {
        if let existing = serverProcess, existing.isRunning {
            return
        }
        let fm = FileManager.default
        let logDir = (dataDir as NSString).appendingPathComponent("logs")
        try? fm.createDirectory(atPath: logDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let logPath = (logDir as NSString).appendingPathComponent("launcher.log")
        if !fm.fileExists(atPath: logPath) {
            fm.createFile(atPath: logPath, contents: nil, attributes: [.posixPermissions: 0o600])
        }

        let resPath = Bundle.main.resourcePath ?? ""
        let appDir = (resPath as NSString).appendingPathComponent("app")
        let webDir = (resPath as NSString).appendingPathComponent("web")
        let port = requestedPort

        guard let pythonExec = resolvePythonExecutable() else {
            self.statusMenuItem.title = "DingSlim: Python 3.9+ not found"
            showMissingPythonAlert()
            return
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pythonExec)
        proc.arguments = [
            "-m", "dingslim", "serve",
            "--port", port,
            "--auto-port",
            "--data-dir", dataDir,
            "--web-root", webDir,
        ]
        var env = ProcessInfo.processInfo.environment
        env["PYTHONPATH"] = appDir
        env["DINGSLIM_DATA_DIR"] = dataDir
        env["DINGSLIM_WEB_DIR"] = webDir
        proc.environment = env

        let fh = FileHandle(forWritingAtPath: logPath)
        if let fh = fh {
            fh.seekToEndOfFile()
            proc.standardOutput = fh
            proc.standardError = fh
        }
        proc.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self = self, !self.isTerminating else { return }
                self.serverProcess = nil
                if self.restartCount < self.maxRestarts {
                    self.restartCount += 1
                    let delay = pow(2.0, Double(self.restartCount))
                    self.statusMenuItem.title = "DingSlim: Restarting (\(self.restartCount)/\(self.maxRestarts))…"
                    DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
                        guard let self = self, !self.isTerminating else { return }
                        self.ensureBackend(openBrowser: false)
                    }
                } else {
                    self.statusMenuItem.title = "DingSlim: Stopped (check logs)"
                }
            }
        }
        do {
            try proc.run()
            self.serverProcess = proc
        } catch {
            self.statusMenuItem.title = "DingSlim: Launch error"
        }
        if let fh = fh {
            try? fh.close()
        }
    }

    private func applyHealthToMenu(_ health: [String: Any], url: URL) {
        let port = url.port ?? 18875
        let edition = (health["edition"] as? String ?? "community").uppercased()
        statusMenuItem.title = "Running (\(edition)) · 127.0.0.1:\(port)"
    }

    private func refreshStatus() {
        let baseURL = activeURL
        var req = URLRequest(url: baseURL.appendingPathComponent("api/health"))
        req.timeoutInterval = 2.0
        URLSession.shared.dataTask(with: req) { [weak self] data, _, _ in
            guard let self = self else { return }
            if let data = data,
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               (obj["ok"] as? Bool) == true {
                DispatchQueue.main.async {
                    self.restartCount = 0
                    self.applyHealthToMenu(obj, url: baseURL)
                }
            } else {
                DispatchQueue.main.async {
                    self.statusMenuItem.title = "DingSlim: Reconnecting…"
                }
            }
        }.resume()
    }

    private func refreshDiskSummary() {
        guard let attrs = try? FileManager.default.attributesOfFileSystem(forPath: "/"),
              let total = attrs[.systemSize] as? NSNumber,
              let free = attrs[.systemFreeSize] as? NSNumber,
              total.doubleValue > 0 else {
            return
        }
        let usedPct = Int(((total.doubleValue - free.doubleValue) / total.doubleValue) * 100.0)
        let freeGB = free.doubleValue / 1_073_741_824.0
        let formattedFree = String(format: "%.1f GB", freeGB)
        diskMenuItem.title = "System SSD: \(usedPct)% used · \(formattedFree) free"
    }

    @objc private func openDingSlim() {
        NSWorkspace.shared.open(activeURL)
    }

    @objc private func quickDiskScan() {
        var comps = URLComponents(url: activeURL, resolvingAgainstBaseURL: false)
        comps?.queryItems = [URLQueryItem(name: "action", value: "quick-scan")]
        NSWorkspace.shared.open(comps?.url ?? activeURL)
    }

    @objc private func openDataFolder() {
        try? FileManager.default.createDirectory(atPath: dataDir, withIntermediateDirectories: true)
        NSWorkspace.shared.open(URL(fileURLWithPath: dataDir))
    }

    @objc private func toggleLaunchAtLogin() {
        let fm = FileManager.default
        if fm.fileExists(atPath: launchAgentPath) {
            try? fm.removeItem(atPath: launchAgentPath)
            loginMenuItem.state = .off
            return
        }
        guard let execPath = Bundle.main.executablePath else { return }
        let plist: [String: Any] = [
            "Label": "dev.dingkit.dingslim",
            "ProgramArguments": [execPath],
            "EnvironmentVariables": ["DINGSLIM_NO_OPEN": "1"],
            "RunAtLoad": true,
        ]
        let dir = (launchAgentPath as NSString).deletingLastPathComponent
        try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        if let data = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0) {
            try? data.write(to: URL(fileURLWithPath: launchAgentPath))
            loginMenuItem.state = .on
        }
    }

    private static let releasesAPIURL = "https://api.github.com/repos/hoverwr-bit/DingSlim/releases/latest"
    private static let fallbackReleaseURL = "https://github.com/hoverwr-bit/DingSlim/releases/latest"
    private static let pipUpgradeCmd = "pip install -U dingslim"

    private static func parseSemver(_ raw: String) -> [Int] {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "^[vV]+", with: "", options: .regularExpression)
        let core = trimmed.split(separator: "-", maxSplits: 1).first.map(String.init) ?? trimmed
        return core.split(separator: ".").map { Int($0) ?? 0 }
    }

    private static func isNewerVersion(_ latest: String, than current: String) -> Bool {
        let a = parseSemver(latest)
        let b = parseSemver(current)
        let count = max(a.count, b.count)
        if count == 0 { return false }
        for i in 0..<count {
            let av = i < a.count ? a[i] : 0
            let bv = i < b.count ? b[i] : 0
            if av != bv { return av > bv }
        }
        return false
    }

    private static func safeReleaseURL(_ raw: String?) -> URL? {
        if let s = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
           let u = URL(string: s),
           u.scheme?.lowercased() == "https",
           let host = u.host?.lowercased(),
           host == "github.com" || host == "dingkit.dev" {
            return u
        }
        return URL(string: fallbackReleaseURL)
    }

    private static func safeEndpointURL(_ raw: String) -> URL? {
        guard let u = URL(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = u.scheme?.lowercased(),
              let host = u.host?.lowercased() else { return nil }
        if scheme == "https" { return u }
        if scheme == "http", host == "127.0.0.1" || host == "localhost" { return u }
        return nil
    }

    private static func makeNotesView(_ notes: String) -> NSScrollView {
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 420, height: 150))
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        let tv = NSTextView(frame: NSRect(x: 0, y: 0, width: 404, height: 150))
        tv.isEditable = false
        tv.isSelectable = true
        tv.isVerticallyResizable = true
        tv.isHorizontallyResizable = false
        tv.autoresizingMask = [.width]
        tv.minSize = NSSize(width: 0, height: 150)
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.textContainer?.containerSize = NSSize(width: 404, height: CGFloat.greatestFiniteMagnitude)
        tv.textContainer?.widthTracksTextView = true
        tv.drawsBackground = true
        tv.backgroundColor = NSColor.textBackgroundColor
        tv.font = NSFont.systemFont(ofSize: 12)
        tv.textContainerInset = NSSize(width: 8, height: 8)
        let clean = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        let clipped = clean.count > 1600 ? String(clean.prefix(1600)) + "\n…" : clean
        tv.string = clipped.isEmpty ? "No release notes provided. Open the release page for full details." : clipped
        scroll.documentView = tv
        return scroll
    }

    @objc private func checkForUpdates() {
        if isCheckingUpdates { return }
        isCheckingUpdates = true
        let current = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.3.3"
        let endpoint = ProcessInfo.processInfo.environment["DINGSLIM_UPDATE_URL"] ?? Self.releasesAPIURL
        guard let url = Self.safeEndpointURL(endpoint) else {
            isCheckingUpdates = false
            return
        }
        var req = URLRequest(url: url, timeoutInterval: 8)
        req.setValue("DingSlim", forHTTPHeaderField: "User-Agent")
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        URLSession.shared.dataTask(with: req) { [weak self] data, _, err in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isCheckingUpdates = false
                NSApp.activate(ignoringOtherApps: true)
                let alert = NSAlert()
                if let err = err {
                    alert.alertStyle = .warning
                    alert.messageText = "Update Check Failed"
                    alert.informativeText = "\(err.localizedDescription)\n(Current: v\(current))"
                    alert.addButton(withTitle: "OK")
                    alert.runModal()
                    return
                }
                guard let data = data,
                      let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                      let rawTag = (obj["tag_name"] as? String) ?? (obj["version"] as? String) else {
                    alert.alertStyle = .warning
                    alert.messageText = "Update Check Failed"
                    alert.informativeText = "Invalid release metadata received.\n(Current: v\(current))"
                    alert.addButton(withTitle: "OK")
                    alert.runModal()
                    return
                }
                let latest = rawTag.trimmingCharacters(in: .whitespacesAndNewlines)
                    .replacingOccurrences(of: "^[vV]+", with: "", options: .regularExpression)
                guard !latest.isEmpty else {
                    alert.alertStyle = .warning
                    alert.messageText = "Update Check Failed"
                    alert.informativeText = "Release metadata missing version.\n(Current: v\(current))"
                    alert.addButton(withTitle: "OK")
                    alert.runModal()
                    return
                }
                let notes = (obj["body"] as? String) ?? (obj["notes"] as? String) ?? ""
                let pub = (obj["published_at"] as? String) ?? ""
                let dateStr = pub.count >= 10 ? String(pub.prefix(10)) : ""
                let dlURL = Self.safeReleaseURL(obj["html_url"] as? String)

                if Self.isNewerVersion(latest, than: current) {
                    alert.messageText = "Update Available: v\(latest)"
                    var info = "v\(current) → v\(latest)"
                    if !dateStr.isEmpty { info += "  (\(dateStr))" }
                    info += "\n\nWhat's New:"
                    alert.informativeText = info
                    alert.accessoryView = Self.makeNotesView(notes)
                    alert.addButton(withTitle: "Open Download Page")
                    alert.addButton(withTitle: "Copy pip Command")
                    alert.addButton(withTitle: "Later")
                    let res = alert.runModal()
                    if res == .alertFirstButtonReturn, let u = dlURL {
                        NSWorkspace.shared.open(u)
                    } else if res == .alertSecondButtonReturn {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(Self.pipUpgradeCmd, forType: .string)
                        let copied = NSAlert()
                        copied.messageText = "Copied to Clipboard"
                        copied.informativeText = "Run in Terminal:\n\(Self.pipUpgradeCmd)"
                        copied.addButton(withTitle: "OK")
                        copied.runModal()
                    }
                } else {
                    alert.messageText = "You're Up to Date"
                    var info = "DingSlim v\(current) is the latest release (v\(latest))."
                    if !dateStr.isEmpty { info += "  ·  \(dateStr)" }
                    alert.informativeText = info
                    if !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        alert.accessoryView = Self.makeNotesView(notes)
                    }
                    alert.addButton(withTitle: "OK")
                    alert.runModal()
                }
            }
        }.resume()
    }

    @objc private func quitApp() {
        NSApplication.shared.terminate(nil)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = DingSlimDelegate()
app.delegate = delegate
app.run()
