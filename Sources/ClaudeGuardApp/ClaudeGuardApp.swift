import SwiftUI
import AppKit
import ClaudeGuardCore

@main
struct ClaudeGuardLauncher {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let viewModel = GuardViewModel()
    private var statusItem: NSStatusItem?
    private var popover: NSPopover?
    private var dashboardWindow: NSWindow?
    private var alertPanel: NSPanel?

    private var isFinishingTermination = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusBarItem()
        setupCallbacks()
        setupSleepWakeObservers()
        viewModel.startIfNeeded()

        // Open dashboard on first launch so user sees the full control center immediately
        showDashboardWindow()
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if isFinishingTermination {
            return .terminateNow
        }
        let isProtected = viewModel.state.isProtected || viewModel.firewallStatus.isAnyBlockActive || viewModel.snapshot.claudeProcess.isFrozen
        if !isProtected {
            isFinishingTermination = true
            Task {
                await viewModel.coordinator.cleanupOnAppQuit(releaseProtectionOnQuit: false)
                NSApp.reply(toApplicationShouldTerminate: true)
            }
            return .terminateLater
        }

        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "当前仍处于断网保护状态，如何退出 ClaudeGuard？"
        alert.informativeText = "检测到 pf 防火墙阻断、Hosts 屏蔽或 Claude 冻结保护正在生效。如不解除保护直接退出，Claude 将保持断网或冻结状态。"
        alert.addButton(withTitle: "解除保护并退出（推荐）")
        alert.addButton(withTitle: "保持保护状态退出")
        alert.addButton(withTitle: "取消")

        let response = alert.runModal()
        switch response {
        case .alertFirstButtonReturn:
            isFinishingTermination = true
            Task {
                await viewModel.coordinator.cleanupOnAppQuit(releaseProtectionOnQuit: true)
                NSApp.reply(toApplicationShouldTerminate: true)
            }
            return .terminateLater
        case .alertSecondButtonReturn:
            isFinishingTermination = true
            Task {
                await viewModel.coordinator.cleanupOnAppQuit(releaseProtectionOnQuit: false)
                NSApp.reply(toApplicationShouldTerminate: true)
            }
            return .terminateLater
        default:
            return .terminateCancel
        }
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "打开主控台", action: #selector(openDashboardMenuAction), keyEquivalent: "o")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 ClaudeGuard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        NSApp.mainMenu = mainMenu
    }

    @objc private func openDashboardMenuAction() {
        showDashboardWindow()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showDashboardWindow()
        return true
    }

    private func setupCallbacks() {
        viewModel.onStatusBarNeedsRefresh = { [weak self] in
            self?.refreshStatusBarAppearance()
        }
        viewModel.onShowEmergencyAlert = { [weak self] title, detail in
            self?.showEmergencyAlertPanel(title: title, detail: detail)
        }
        viewModel.onDismissEmergencyAlert = { [weak self] in
            self?.alertPanel?.close()
            self?.alertPanel = nil
        }
        viewModel.onOpenDashboard = { [weak self] in
            self?.showDashboardWindow()
        }
    }

    private func setupSleepWakeObservers() {
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.viewModel.handleSystemWake()
            }
        }
    }

    // MARK: - Menu Bar Status Item

    private func setupStatusBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.action = #selector(togglePopover(_:))
            button.target = self
            button.imagePosition = .imageLeading
        }
        statusItem = item

        let pop = NSPopover()
        pop.behavior = .transient
        pop.animates = true
        pop.contentViewController = NSHostingController(
            rootView: MenuBarPopoverView(
                vm: viewModel,
                onOpenDashboard: { [weak self] in
                    self?.popover?.performClose(nil)
                    self?.showDashboardWindow()
                },
                onRequestQuit: { [weak self] in
                    self?.popover?.performClose(nil)
                    self?.requestSafeQuit()
                }
            )
        )
        popover = pop

        refreshStatusBarAppearance()
    }

    private func refreshStatusBarAppearance() {
        guard let button = statusItem?.button else { return }

        let symbolName = viewModel.statusSymbolName
        let tintNSColor: NSColor
        switch viewModel.state {
        case .safe:
            tintNSColor = NSColor(calibratedRed: 0.12, green: 0.74, blue: 0.45, alpha: 1.0)
        case .initializing:
            tintNSColor = NSColor.systemBlue
        case .warning, .wakeGuard:
            tintNSColor = NSColor.systemOrange
        case .protected:
            tintNSColor = NSColor.systemRed
        case .paused:
            tintNSColor = NSColor.secondaryLabelColor
        }

        let symbolConfig = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .semibold)
            .applying(NSImage.SymbolConfiguration(paletteColors: [tintNSColor]))
        if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "ClaudeGuard")?
            .withSymbolConfiguration(symbolConfig) {
            img.isTemplate = false
            button.image = img
        }

        let title = " " + viewModel.menuBarShortTitle
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .semibold),
            .foregroundColor: viewModel.state.isProtected ? NSColor.systemRed : NSColor.labelColor
        ]
        button.attributedTitle = NSAttributedString(string: title, attributes: attrs)
        button.toolTip = "ClaudeGuard — \(viewModel.state.statusTitle)"
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let button = statusItem?.button, let popover else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    // MARK: - Main Dashboard Window

    private func showDashboardWindow() {
        if let win = dashboardWindow {
            NSApp.setActivationPolicy(.regular)
            win.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }

        let contentView = MainDashboardView(vm: viewModel)
        let hosting = NSHostingController(rootView: contentView)
        let window = NSWindow(contentViewController: hosting)
        window.title = "ClaudeGuard — Claude 网络保护卫士"
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.setContentSize(NSSize(width: 980, height: 680))
        window.minSize = NSSize(width: 880, height: 600)
        window.center()
        window.isReleasedWhenClosed = false
        window.delegate = self

        dashboardWindow = window
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowWillClose(_ notification: Notification) {
        if let win = notification.object as? NSWindow, win == dashboardWindow {
            // Return cleanly to pure menu bar background agent when dashboard window is closed
            DispatchQueue.main.async {
                if self.alertPanel?.isVisible != true {
                    NSApp.setActivationPolicy(.accessory)
                }
            }
        }
    }

    // MARK: - Emergency Floating Alert HUD

    private func showEmergencyAlertPanel(title: String, detail: String) {
        alertPanel?.close()

        let view = EmergencyAlertView(
            vm: viewModel,
            title: title,
            detail: detail,
            onOpenDashboard: { [weak self] in
                self?.showDashboardWindow()
            },
            onDismiss: { [weak self] in
                self?.alertPanel?.close()
                self?.alertPanel = nil
            }
        )

        let hosting = NSHostingController(rootView: view)
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 490, height: 240),
            styleMask: [.titled, .closable, .nonactivatingPanel, .hudWindow],
            backing: .buffered,
            defer: false
        )
        panel.contentViewController = hosting
        panel.title = "⚠️ ClaudeGuard 紧急断网保护"
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isFloatingPanel = true
        panel.center()
        panel.orderFrontRegardless()

        alertPanel = panel
    }

    // MARK: - Safe Quit Dialog

    private func requestSafeQuit() {
        NSApp.terminate(nil)
    }
}
