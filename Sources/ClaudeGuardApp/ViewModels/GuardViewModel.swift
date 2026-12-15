import Foundation
import AppKit
import SwiftUI
import UserNotifications
import ClaudeGuardCore

public struct LatencySample: Identifiable, Sendable {
    public let id = UUID()
    public let timestamp: Date
    public let latencyMs: Int
    public let isSafe: Bool
}

@MainActor
public final class GuardViewModel: ObservableObject {
    @Published public var state: ProtectionState = .initializing
    @Published public var snapshot: NetworkSnapshot = NetworkSnapshot()
    @Published public var assessment: RiskAssessment = RiskAssessment(findings: [])
    @Published public var firewallStatus: FirewallRuntimeStatus = FirewallRuntimeStatus()
    @Published public var config: ProtectionConfig
    @Published public var auditEvents: [AuditEvent] = []
    @Published public var latencyHistory: [LatencySample] = []

    @Published public var isWorkingOnFirewall = false
    @Published public var firewallActionFeedback: String?
    @Published public var launchAtLoginEnabled: Bool = false
    @Published public var isManualChecking: Bool = false
    @Published public var lastManualCheckFeedback: String?
    @Published public var recoveryCountdownText: String?

    @Published public var activeAlertTitle: String?
    @Published public var activeAlertDetail: String?

    // UI transient state (stored on @MainActor ObservableObject for CommandLineTools SDK compatibility without SwiftUIMacros)
    @Published public var selectedDashboardTabRaw: String = "实时监控"
    @Published public var blockedKeywordsText: String = ""
    @Published public var showCountryEditor: Bool = false
    @Published public var editingBlacklist: Bool = false
    @Published public var countrySearchText: String = ""
    @Published public var clashURLText: String = ""
    @Published public var clashSocketText: String = ""
    @Published public var clashSecretText: String = ""
    @Published public var groupNamesText: String = ""
    @Published public var customHostText: String = ""
    @Published public var customPortText: String = ""
    @Published public var logFilterLevel: AuditLevel? = nil
    @Published public var logSearchText: String = ""

    public let coordinator: ProtectionCoordinator
    public var onShowEmergencyAlert: ((String, String) -> Void)?
    public var onDismissEmergencyAlert: (() -> Void)?
    public var onOpenDashboard: (() -> Void)?
    public var onStatusBarNeedsRefresh: (() -> Void)?

    private var hasStarted = false
    private var countdownTimer: Timer?

    public init() {
        let loaded = ProtectionConfig.load()
        self.config = loaded
        self.coordinator = ProtectionCoordinator(config: loaded)
        self.launchAtLoginEnabled = Self.isLaunchAgentInstalled()
        syncFormFieldsFromConfig(loaded)
    }

    public func syncFormFieldsFromConfig(_ cfg: ProtectionConfig) {
        blockedKeywordsText = cfg.blockedNodeKeywords.joined(separator: ", ")
        clashURLText = cfg.clashControllerURL
        clashSocketText = cfg.clashUnixSocketPath
        clashSecretText = cfg.clashSecret
        groupNamesText = cfg.clashClaudeGroupNames.joined(separator: ", ")
        customHostText = cfg.customProxyHost
        customPortText = "\(cfg.customProxyPort)"
    }

    public func startIfNeeded() {
        guard !hasStarted else { return }
        hasStarted = true

        requestNotificationPermissionIfBundled()

        Task { [weak self] in
            guard let self else { return }
            await self.coordinator.setUpdateHandler { [weak self] update in
                Task { @MainActor [weak self] in
                    self?.applyUpdate(update)
                }
            }
            await self.coordinator.start()
            let events = await self.coordinator.getAuditEvents()
            self.auditEvents = events
        }
    }

    private func applyUpdate(_ update: CoordinatorUpdate) {
        self.state = update.state
        self.snapshot = update.snapshot
        self.assessment = update.assessment
        self.firewallStatus = update.firewallStatus
        self.config = update.config

        if let ms = update.snapshot.claudeTrace.latencyMs, update.snapshot.claudeTrace.reachable {
            latencyHistory.append(LatencySample(timestamp: update.snapshot.timestamp, latencyMs: ms, isSafe: update.assessment.isHealthy))
            if latencyHistory.count > 40 {
                latencyHistory.removeFirst(latencyHistory.count - 40)
            }
        }

        Task {
            let events = await coordinator.getAuditEvents()
            self.auditEvents = events
        }

        onStatusBarNeedsRefresh?()
        syncRecoveryCountdownTimer()

        if update.shouldNotifyAutoRecovered, let summary = update.autoRecoveredSummary {
            self.lastManualCheckFeedback = "自动复检通过，已自动解除断网保护：\(summary)"
            onDismissEmergencyAlert?()
            if config.sendSystemNotification {
                postLocalNotification(title: "ClaudeGuard 已自动解除断网保护", body: summary, isCritical: false)
            }
        }

        if update.shouldTriggerAlertPopup, let title = update.alertReasonTitle, let detail = update.alertReasonDetail {
            self.activeAlertTitle = title
            self.activeAlertDetail = detail
            if config.playAlertSound {
                NSSound(named: NSSound.Name("Basso"))?.play()
                NSSound.beep()
            }
            if config.sendSystemNotification {
                postLocalNotification(title: "ClaudeGuard 断网保护已触发", body: "\(title)\n\(detail)", isCritical: true)
            }
            onShowEmergencyAlert?(title, detail)
        }
    }

    private func syncRecoveryCountdownTimer() {
        if let nextDate = state.nextRecheckDate {
            updateCountdownText(target: nextDate)
            if countdownTimer == nil {
                countdownTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
                    Task { @MainActor [weak self] in
                        guard let self, let target = self.state.nextRecheckDate else {
                            self?.stopRecoveryCountdownTimer()
                            return
                        }
                        self.updateCountdownText(target: target)
                    }
                }
            }
        } else {
            stopRecoveryCountdownTimer()
        }
    }

    private func stopRecoveryCountdownTimer() {
        countdownTimer?.invalidate()
        countdownTimer = nil
        recoveryCountdownText = nil
    }

    private func updateCountdownText(target: Date) {
        let secs = max(0, Int(target.timeIntervalSinceNow.rounded(.up)))
        let mins = secs / 60
        let rem = secs % 60
        recoveryCountdownText = String(format: "%02d:%02d", mins, rem)
    }

    // MARK: - Actions

    public func commitConfig(_ mutate: (inout ProtectionConfig) -> Void) {
        var copy = config
        mutate(&copy)
        config = copy
        Task {
            await coordinator.updateConfig(copy)
        }
    }

    public func refreshNow() {
        guard !isManualChecking else { return }
        isManualChecking = true
        lastManualCheckFeedback = "正在执行全链路体检（系统代理 / TUN / Clash / 出口 IP / 直连防泄）..."
        Task { [weak self] in
            guard let self else { return }
            let summary = await self.coordinator.refreshNow()
            self.isManualChecking = false
            self.lastManualCheckFeedback = summary
        }
    }

    public func triggerManualProtection() {
        Task { await coordinator.triggerManualProtection() }
    }

    public func releaseProtection(alsoRelaunchClaude: Bool = false, updateLockedBaseline: Bool = false) {
        Task {
            await coordinator.releaseProtection(
                alsoRelaunchClaude: alsoRelaunchClaude,
                updateLockedBaseline: updateLockedBaseline
            )
        }
    }

    public func lockCurrentIP() {
        Task { await coordinator.lockCurrentExitIP() }
    }

    public func clearLockedIP() {
        Task { await coordinator.clearLockedExitIP() }
    }

    public func togglePauseMonitoring() {
        commitConfig { $0.monitoringEnabled.toggle() }
    }

    public func installFirewallHelper() {
        isWorkingOnFirewall = true
        firewallActionFeedback = nil
        Task {
            let res = await coordinator.installFirewallHelper()
            isWorkingOnFirewall = false
            firewallActionFeedback = res.message
        }
    }

    public func uninstallFirewallHelper() {
        isWorkingOnFirewall = true
        firewallActionFeedback = nil
        Task {
            let res = await coordinator.uninstallFirewallHelper()
            isWorkingOnFirewall = false
            firewallActionFeedback = res.message
        }
    }

    public func refreshFirewallStatus() {
        Task { await coordinator.refreshFirewallStatus() }
    }

    public func runFiveSecondDrill() {
        Task {
            await coordinator.triggerManualProtection(reason: "5 秒断网保护安全演练（将自动解除）")
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            await coordinator.releaseProtection(alsoRelaunchClaude: false)
        }
    }

    public func freezeClaude() { Task { await coordinator.freezeClaudeManually() } }
    public func resumeClaude() { Task { await coordinator.resumeClaudeManually() } }
    public func terminateClaude() { Task { await coordinator.terminateClaudeManually() } }
    public func launchClaude() { Task { await coordinator.launchClaudeManually() } }
    public func clearLogs() {
        Task {
            await coordinator.clearAuditLogs()
            self.auditEvents = []
        }
    }

    public func handleSystemWake() {
        Task { await coordinator.handleSystemWake() }
    }

    // MARK: - Launch at Login via LaunchAgent (works cleanly for standalone .app bundles)

    private static var launchAgentURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/com.claudeguard.agent.plist")
    }

    public static func isLaunchAgentInstalled() -> Bool {
        FileManager.default.fileExists(atPath: launchAgentURL.path)
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        let url = Self.launchAgentURL
        if enabled {
            let executablePath = Bundle.main.executablePath ?? ProcessInfo.processInfo.arguments.first ?? "/Applications/ClaudeGuard.app/Contents/MacOS/ClaudeGuard"
            let plist: [String: Any] = [
                "Label": "com.claudeguard.agent",
                "ProgramArguments": [executablePath],
                "RunAtLoad": true,
                "KeepAlive": false
            ]
            do {
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
                try data.write(to: url, options: .atomic)
                launchAtLoginEnabled = true
            } catch {
                firewallActionFeedback = "设置开机自启失败：\(error.localizedDescription)"
                launchAtLoginEnabled = false
            }
        } else {
            try? FileManager.default.removeItem(at: url)
            launchAtLoginEnabled = false
        }
    }

    // MARK: - Notifications

    private func requestNotificationPermissionIfBundled() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    private func postLocalNotification(title: String, body: String, isCritical: Bool = true) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = isCritical ? .defaultCritical : .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req)
    }

    // MARK: - Presentation Helpers

    public var accentColor: Color {
        switch state {
        case .safe: return Color(red: 0.10, green: 0.72, blue: 0.45)
        case .initializing: return .blue
        case .warning, .wakeGuard: return Color(red: 0.92, green: 0.62, blue: 0.12)
        case .protected: return Color(red: 0.88, green: 0.22, blue: 0.24)
        case .paused: return .secondary
        }
    }

    public var statusSymbolName: String {
        switch state {
        case .safe: return "checkmark.shield.fill"
        case .initializing: return "shield.lefthalf.filled"
        case .warning: return "exclamationmark.shield.fill"
        case .wakeGuard: return "moon.stars.fill"
        case .protected: return "lock.shield.fill"
        case .paused: return "shield.slash.fill"
        }
    }

    public var menuBarShortTitle: String {
        switch state {
        case .initializing:
            return "检测中"
        case .safe:
            let code = snapshot.effectiveCountryCode ?? "OK"
            if config.showLatencyInMenuBar, let ms = snapshot.claudeTrace.latencyMs {
                return "\(code) \(ms)ms"
            }
            return code
        case .warning(_, let count, let threshold):
            return "波动 \(count)/\(threshold)"
        case .wakeGuard(let sec):
            return "唤醒锁 \(sec)s"
        case .protected:
            return "已熔断"
        case .paused:
            return "已暂停"
        }
    }
}
