// MySecure — native macOS shell.
//
// Starts the Python scan engine as a child process and shows its local UI
// (listening only on 127.0.0.1) in a WebKit window. No browser is needed;
// the engine stops when the window closes.
import AppKit
import WebKit

/// UI language: ~/.mysecure/settings.json "lang", else the macOS preferred language.
func isEnglish() -> Bool {
    let url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".mysecure/settings.json")
    if let data = try? Data(contentsOf: url),
       let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
       let lang = obj["lang"] as? String { return lang == "en" }
    return !(Locale.preferredLanguages.first ?? "en").hasPrefix("tr")
}
func L(_ tr: String, _ en: String) -> String { isEnglish() ? en : tr }

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, NSWindowDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    var engine: Process?
    var baseURL: URL?
    let splash = NSTextField(labelWithString: L("MySecure başlatılıyor…", "Starting MySecure…"))

    // ------------------------------------------------------------ yaşam döngüsü
    func applicationDidFinishLaunching(_ note: Notification) {
        buildMenu()
        buildWindow()
        startEngine()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ note: Notification) {
        if let e = engine, e.isRunning {
            e.terminate()
            e.waitUntilExit()
        }
    }

    // ------------------------------------------------------------ motor
    func pythonPath() -> String? {
        let fm = FileManager.default
        let candidates = [
            "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ]
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    func startEngine() {
        guard let res = Bundle.main.resourcePath, let py = pythonPath() else {
            fail(L("Python 3 bulunamadı. Lütfen python.org'dan veya `brew install python` ile kurun.", "Python 3 was not found. Install it from python.org or with `brew install python`."))
            return
        }
        let runPy = res + "/engine/run.py"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: py)
        p.arguments = ["-I", runPy, "--no-open", "--port", "0", "--parent", String(getpid())]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p.environment = env
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle(forWritingAtPath: logPath()) ?? FileHandle.nullDevice

        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let data = h.availableData
            guard !data.isEmpty, let line = String(data: data, encoding: .utf8) else { return }
            if let r = line.range(of: #"http://127\.0\.0\.1:\d+/"#, options: .regularExpression),
               let url = URL(string: String(line[r])) {
                h.readabilityHandler = nil
                DispatchQueue.main.async { self?.load(url) }
            }
        }
        p.terminationHandler = { [weak self] proc in
            DispatchQueue.main.async {
                if self?.baseURL == nil { self?.fail(L("Tarama motoru başlatılamadı (çıkış kodu \(proc.terminationStatus)). Günlük: ~/.mysecure/app.log", "The scan engine could not start (exit code \(proc.terminationStatus)). Log: ~/.mysecure/app.log")) }
            }
        }
        do { try p.run(); engine = p } catch { fail(L("Motor çalıştırılamadı: ", "Could not run the engine: ") + error.localizedDescription) }
    }

    func logPath() -> String {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".mysecure")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let f = dir.appendingPathComponent("app.log").path
        if !FileManager.default.fileExists(atPath: f) { FileManager.default.createFile(atPath: f, contents: nil) }
        let h = FileHandle(forWritingAtPath: f); h?.seekToEndOfFile(); h?.closeFile()
        return f
    }

    func load(_ url: URL) {
        baseURL = url
        splash.isHidden = true
        webView.isHidden = false
        var comps = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        comps.queryItems = [URLQueryItem(name: "native", value: "1")]
        webView.load(URLRequest(url: comps.url!))
    }

    func fail(_ msg: String) {
        splash.stringValue = msg
        splash.textColor = .systemRed
    }

    // ------------------------------------------------------------ pencere
    func buildWindow() {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()  // çerez/önbellek diske yazılmaz
        cfg.preferences.javaScriptCanOpenWindowsAutomatically = false
        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        webView.isHidden = true

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1280, height: 860),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        window.title = "MySecure"
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.backgroundColor = NSColor(red: 0.04, green: 0.055, blue: 0.086, alpha: 1)
        window.appearance = NSAppearance(named: .darkAqua)
        window.minSize = NSSize(width: 980, height: 640)
        window.setFrameAutosaveName("MySecureMain")
        window.delegate = self

        let container = NSView()
        webView.translatesAutoresizingMaskIntoConstraints = false
        splash.translatesAutoresizingMaskIntoConstraints = false
        splash.textColor = .secondaryLabelColor
        splash.font = .systemFont(ofSize: 15, weight: .medium)
        container.addSubview(webView)
        container.addSubview(splash)
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: container.topAnchor),
            webView.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            splash.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            splash.centerYAnchor.constraint(equalTo: container.centerYAnchor),
        ])
        window.contentView = container
        if !window.setFrameUsingName("MySecureMain") { window.center() }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    // Yalnızca yerel motora gidilebilir; dış bağlantılar varsayılan tarayıcıda açılır
    func webView(_ wv: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        if url.host == "127.0.0.1" && url.port == baseURL?.port { return decisionHandler(.allow) }
        if url.scheme == "https" { NSWorkspace.shared.open(url) }
        decisionHandler(.cancel)
    }

    func webView(_ wv: WKWebView, createWebViewWith cfg: WKWebViewConfiguration, for action: WKNavigationAction,
                 windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = action.request.url, url.scheme == "https" { NSWorkspace.shared.open(url) }
        return nil
    }

    func webViewWebContentProcessDidTerminate(_ wv: WKWebView) { wv.reload() }
    // The page reloads after a language switch: rebuild the menus in the new language.
    func webView(_ wv: WKWebView, didFinish navigation: WKNavigation!) { buildMenu() }

    // ------------------------------------------------------------ menü
    func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: L("MySecure Hakkında", "About MySecure"), action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: L("MySecure'u Gizle", "Hide MySecure"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: L("MySecure'dan Çık", "Quit MySecure"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: L("Düzen", "Edit"))
        edit.addItem(withTitle: L("Geri Al", "Undo"), action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(.separator())
        edit.addItem(withTitle: L("Kes", "Cut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: L("Kopyala", "Copy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: L("Yapıştır", "Paste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: L("Tümünü Seç", "Select All"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit

        let viewItem = NSMenuItem(); main.addItem(viewItem)
        let view = NSMenu(title: L("Görünüm", "View"))
        view.addItem(withTitle: L("Yenile", "Reload"), action: #selector(reloadPage), keyEquivalent: "r")
        viewItem.submenu = view

        let winItem = NSMenuItem(); main.addItem(winItem)
        let win = NSMenu(title: L("Pencere", "Window"))
        win.addItem(withTitle: L("Küçült", "Minimize"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: L("Kapat", "Close"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = win
        NSApp.windowsMenu = win
        NSApp.mainMenu = main
    }

    @objc func reloadPage() { webView.reload() }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
