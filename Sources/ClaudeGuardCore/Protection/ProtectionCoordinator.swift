import Foundation

public struct CoordinatorUpdate: Sendable {
    public let state: ProtectionState
    public let snapshot: NetworkSnapshot
    public let assessment: RiskAssessment
    public let firewallStatus: FirewallRuntimeStatus
    public let config: ProtectionConfig
    public let latestEvent: AuditEvent?
    public let shouldTriggerAlertPopup: Bool
    public let alertReasonTitle: String?
    public let alertReasonDetail: String?
    public let shouldNotifyAutoRecovered: Bool
    public let autoRecoveredSummary: String?
}

public actor ProtectionCoordinator {
    private var config: ProtectionConfig
    private var state: ProtectionState = .initializing
    private var latestSnapshot = NetworkSnapshot()
    private var latestAssessment = RiskAssessment(findings: [])
    private var firewallStatus = FirewallRuntimeStatus()
    private var baseline = RiskBaseline()
    private var auditEvents: [AuditEvent] = []
    private static var auditLogFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport
            .appendingPathComponent("ClaudeGuard", isDirectory: true)
            .appendingPathComponent("audit.jsonl")
    }

    private let systemProxyMonitor = SystemProxyMonitor()
    private let clashClient = ClashControllerClient()
    private let probeEngine = NetworkProbeEngine()
    private let firewallController = FirewallController()

    private var pollTask: Task<Void, Never>?
    private var recoveryRecheckTask: Task<Void, Never>?
    private var relaunchGuardTask: Task<Void, Never>?
    private var wakeGuardTask: Task<Void, Never>?
    private var isProbing = false
    private var consecutiveSoftFailures = 0
    private var consecutiveHealthyChecks = 0
    private var lastDNSCacheRefresh = Date.distantPast
    private var lastKnownSystemProxyEnabled = false

    private var updateHandler: (@Sendable (CoordinatorUpdate) -> Void)?

    public init(config: ProtectionConfig = ProtectionConfig.load()) {
        self.config = config
        self.auditEvents = Self.loadPersistedAuditEvents()
    }

    public func setUpdateHandler(_ handler: @escaping @Sendable (CoordinatorUpdate) -> Void) {
        self.updateHandler = handler
    }

    public func getAuditEvents() -> [AuditEvent] {
        auditEvents
    }

    public func getCurrentConfig() -> ProtectionConfig {
        config
    }

    public func getCurrentState() -> ProtectionState {
        state
    }

    public func start() async {
        firewallStatus = await firewallController.inspectStatus()
        let initialProxy = SystemProxyMonitor.readCurrentProxyStatus()
        lastKnownSystemProxyEnabled = initialProxy.isAnyEnabled

        // Cache Anthropic IPs proactively while online
        await firewallController.cacheResolvedDomainIPs(domains: config.protectedDomains)
        lastDNSCacheRefresh = Date()

        // Start event-driven macOS SCDynamicStore observer for instant proxy/route change reaction
        systemProxyMonitor.startObserving { [weak self] newProxy, changedKey in
            guard let self else { return }
            Task {
                await self.handleSystemNetworkChange(newProxy: newProxy, changedKey: changedKey)
            }
        }

        appendLog(.info, title: "ClaudeGuard 启动", detail: "开始实时监测 macOS 代理与 Claude 网络路由（正常状态守护间隔 \(Int(config.pollIntervalSeconds))s，熔断后每 \(Int(config.protectedRecheckIntervalMinutes)) 分钟自动复检）")

        if !config.monitoringEnabled {
            state = .paused
            emitUpdate()
            return
        }

        await runCheckCycle(triggerSource: "启动首次体检")
        if !state.isProtected {
            startPollingLoop()
        }
    }

    public func stop() {
        pollTask?.cancel()
        pollTask = nil
        recoveryRecheckTask?.cancel()
        recoveryRecheckTask = nil
        relaunchGuardTask?.cancel()
        relaunchGuardTask = nil
        wakeGuardTask?.cancel()
        wakeGuardTask = nil
        systemProxyMonitor.stopObserving()
    }

    public func updateConfig(_ newConfig: ProtectionConfig) async {
        let intervalChanged = newConfig.pollIntervalSeconds != config.pollIntervalSeconds
        let monitoringChanged = newConfig.monitoringEnabled != config.monitoringEnabled
        let recoveryChanged = newConfig.recoveryPolicy != config.recoveryPolicy ||
            newConfig.protectedRecheckIntervalMinutes != config.protectedRecheckIntervalMinutes
        let clashChanged = newConfig.clashControllerURL != config.clashControllerURL ||
            newConfig.clashUnixSocketPath != config.clashUnixSocketPath ||
            newConfig.clashAutoDiscover != config.clashAutoDiscover ||
            newConfig.clashSecret != config.clashSecret

        config = newConfig
        try? config.save()

        if clashChanged {
            await clashClient.resetDiscoveryCache()
        }

        if monitoringChanged {
            if config.monitoringEnabled {
                state = .initializing
                appendLog(.info, title: "恢复实时监控", detail: "已重新开启 Claude 网络动态监测")
                startPollingLoop()
                await runCheckCycle(triggerSource: "恢复监控")
            } else {
                pollTask?.cancel()
                pollTask = nil
                recoveryRecheckTask?.cancel()
                recoveryRecheckTask = nil
                state = .paused
                appendLog(.warning, title: "已暂停监控", detail: "用户手动暂停了实时网络监测")
                emitUpdate()
            }
            return
        }

        if case .protected(let reason, let triggeredAt, let isManual, let recovered, _) = state, recoveryChanged {
            if !isManual && config.recoveryPolicy == .autoCheckEveryInterval {
                pollTask?.cancel()
                pollTask = nil
                let next = nextRecoveryDate()
                state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: false, networkRecoveredNow: recovered, nextRecheckAt: next)
                startProtectedRecheckLoop()
                startProtectedRelaunchGuardLoop()
            } else {
                recoveryRecheckTask?.cancel()
                recoveryRecheckTask = nil
                state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: recovered, nextRecheckAt: nil)
                if config.monitoringEnabled {
                    startPollingLoop()
                }
            }
        } else if intervalChanged && config.monitoringEnabled && !state.isProtected {
            startPollingLoop()
        }

        emitUpdate()
    }

    public func lockCurrentExitIP() async {
        guard let ip = latestSnapshot.effectiveExitIP else { return }
        config.lockedExitIP = ip
        config.checkExitIPChanged = true
        try? config.save()
        appendLog(.info, title: "已锁定当前安全出口 IP", detail: "锁定 IP: \(ip)（偏离将立即熔断）", ip: ip, country: latestSnapshot.effectiveCountryCode)
        emitUpdate()
    }

    public func clearLockedExitIP() async {
        config.lockedExitIP = nil
        try? config.save()
        appendLog(.info, title: "已解除出口 IP 锁定", detail: "允许同白名单地区内 IP 正常变动")
        emitUpdate()
    }

    public func refreshNow() async -> String {
        // Wait cleanly if a background probe is currently in flight
        var waited = 0
        while isProbing && waited < 35 {
            try? await Task.sleep(nanoseconds: 150_000_000)
            waited += 1
        }

        // If currently in automatic protection with interval auto-recovery, run the full zero-leak recovery check right now!
        if case .protected(_, _, let isManual, _, _) = state, !isManual && config.recoveryPolicy == .autoCheckEveryInterval {
            let recovered = await performProtectedRecoveryCheck(triggerSource: "手动立即体检")
            let timeStr = DateFormatter.localizedString(from: latestSnapshot.timestamp, dateStyle: .none, timeStyle: .medium)
            if recovered {
                let countryStr = CountryCatalog.displayName(for: latestSnapshot.effectiveCountryCode)
                return "体检通过 (\(timeStr))：代理与 Claude 路由已恢复正常（\(countryStr) · \(latestSnapshot.effectiveExitIP ?? "-")），已自动解除熔断！"
            } else {
                return "体检完成 (\(timeStr))：尚未恢复 — \(latestAssessment.summary)（已重置下一次 \(Int(config.protectedRecheckIntervalMinutes)) 分钟自动复检）"
            }
        }

        firewallStatus = await firewallController.inspectStatus()
        await runCheckCycle(triggerSource: "手动立即体检", forceEvenIfPaused: true)

        let timeStr = DateFormatter.localizedString(from: latestSnapshot.timestamp, dateStyle: .none, timeStyle: .medium)
        let exitStr = latestSnapshot.effectiveExitIP ?? "无出口 IP"
        let countryStr = CountryCatalog.displayName(for: latestSnapshot.effectiveCountryCode)
        let rttStr = latestSnapshot.claudeTrace.latencyMs.map { "\($0)ms" } ?? "-"
        let summary: String
        if latestAssessment.isHealthy {
            summary = "体检完成 (\(timeStr))：代理正常 · \(countryStr) · \(exitStr) · 延迟 \(rttStr)"
        } else {
            summary = "体检完成 (\(timeStr))：发现异常 — \(latestAssessment.summary)"
        }

        appendLog(
            latestAssessment.isHealthy ? .success : .warning,
            title: "手动立即体检",
            detail: summary,
            ip: latestSnapshot.effectiveExitIP,
            country: latestSnapshot.effectiveCountryCode
        )
        emitUpdate()
        return summary
    }

    public func triggerManualProtection(reason: String = "用户手动启动断网保护") async {
        await activateProtection(
            reasonTitle: "手动断网保护已激活",
            reasonDetail: reason,
            isManual: true
        )
    }

    public func releaseProtection(alsoRelaunchClaude: Bool = false, updateLockedBaseline: Bool = false) async {
        wakeGuardTask?.cancel()
        wakeGuardTask = nil
        recoveryRecheckTask?.cancel()
        recoveryRecheckTask = nil
        relaunchGuardTask?.cancel()
        relaunchGuardTask = nil

        let fwRes = await firewallController.disableBlock()
        let procOutcome = await ClaudeProcessController.resumeClaude()

        if alsoRelaunchClaude {
            let status = await ClaudeProcessController.inspectStatus()
            if !status.isRunning {
                _ = await ClaudeProcessController.launchClaudeApp()
            }
        }

        // Reset transient drift baseline so a deliberate node switch confirmed by the user does not immediately re-trip
        baseline.previousSafeExitIP = nil
        baseline.previousSafeCountry = nil
        if updateLockedBaseline, let currentIP = latestSnapshot.effectiveExitIP {
            config.lockedExitIP = currentIP
            try? config.save()
        }

        firewallStatus = await firewallController.inspectStatus()
        consecutiveSoftFailures = 0
        consecutiveHealthyChecks = 0

        if config.monitoringEnabled {
            state = .initializing
        } else {
            state = .paused
        }

        appendLog(
            .success,
            title: "已解除断网保护",
            detail: "\(fwRes.message)；\(procOutcome.message)",
            ip: latestSnapshot.effectiveExitIP,
            country: latestSnapshot.effectiveCountryCode
        )
        emitUpdate()

        if config.monitoringEnabled {
            await runCheckCycle(triggerSource: "解除保护后复检")
            if !state.isProtected {
                startPollingLoop()
            }
        }
    }

    public func handleSystemWake() async {
        guard config.monitoringEnabled && config.enableWakeFromSleepGuard else { return }
        if case .protected = state { return }

        let duration = max(2, Int(config.wakeGuardDurationSeconds.rounded()))
        appendLog(.warning, title: "检测到系统休眠唤醒", detail: "自动开启 \(duration) 秒瞬态保护窗，防止唤醒瞬间代理未就绪导致 Claude 直连泄露")

        _ = await firewallController.enableBlock(config: config)
        if config.claudeProcessAction == .freeze {
            _ = await ClaudeProcessController.freezeClaude()
        }
        firewallStatus = await firewallController.inspectStatus()
        state = .wakeGuard(remainingSeconds: duration)
        emitUpdate()

        wakeGuardTask?.cancel()
        wakeGuardTask = Task { [weak self] in
            guard let self else { return }
            for sec in stride(from: duration, through: 1, by: -1) {
                if Task.isCancelled { return }
                await self.updateWakeGuardCountdown(sec)
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
            if Task.isCancelled { return }
            await self.finishWakeGuardWindow()
        }
    }

    private func updateWakeGuardCountdown(_ remaining: Int) {
        if case .wakeGuard = state {
            state = .wakeGuard(remainingSeconds: remaining)
            emitUpdate()
        }
    }

    private func finishWakeGuardWindow() async {
        guard case .wakeGuard = state else { return }
        await runCheckCycle(triggerSource: "唤醒保护窗结束校验")
        if latestAssessment.isHealthy {
            await releaseProtection(alsoRelaunchClaude: false)
        } else {
            let top = latestAssessment.tripFindings.first
            await activateProtection(
                reasonTitle: top?.title ?? "唤醒后代理尚未恢复安全",
                reasonDetail: top?.detail ?? "已自动转入持续断网保护状态，将按策略定时复检并在恢复后自动解除。",
                isManual: false
            )
        }
    }

    // MARK: - Firewall & Process Helpers exposed for UI

    public func installFirewallHelper() async -> (success: Bool, message: String) {
        let result = await firewallController.installHelperWithAdminPrompt()
        firewallStatus = await firewallController.inspectStatus()
        appendLog(result.success ? .success : .warning, title: result.success ? "防火墙守护组件已安装" : "防火墙安装未完成", detail: result.message)
        emitUpdate()
        return result
    }

    public func uninstallFirewallHelper() async -> (success: Bool, message: String) {
        let result = await firewallController.uninstallHelperWithAdminPrompt()
        firewallStatus = await firewallController.inspectStatus()
        appendLog(result.success ? .info : .warning, title: result.success ? "防火墙守护组件已卸载" : "防火墙卸载失败", detail: result.message)
        emitUpdate()
        return result
    }

    public func refreshFirewallStatus() async {
        firewallStatus = await firewallController.inspectStatus()
        emitUpdate()
    }

    public func freezeClaudeManually() async {
        let res = await ClaudeProcessController.freezeClaude()
        latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        appendLog(.warning, title: "手动冻结 Claude", detail: res.message)
        emitUpdate()
    }

    public func resumeClaudeManually() async {
        let res = await ClaudeProcessController.resumeClaude()
        latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        appendLog(.info, title: "手动解冻 Claude", detail: res.message)
        emitUpdate()
    }

    public func terminateClaudeManually() async {
        let res = await ClaudeProcessController.terminateClaude()
        latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        appendLog(.warning, title: "手动关闭 Claude", detail: res.message)
        emitUpdate()
    }

    public func launchClaudeManually() async {
        let ok = await ClaudeProcessController.launchClaudeApp()
        try? await Task.sleep(nanoseconds: 500_000_000)
        latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        appendLog(ok ? .info : .warning, title: ok ? "已启动 Claude Desktop" : "未找到 Claude Desktop", detail: ok ? "正在拉起 /Applications/Claude.app" : "请确认已安装 Claude.app")
        emitUpdate()
    }

    public func clearAuditLogs() {
        auditEvents.removeAll()
        try? FileManager.default.removeItem(at: Self.auditLogFileURL)
        emitUpdate()
    }

    public func cleanupOnAppQuit(releaseProtectionOnQuit: Bool) async {
        stop()
        if releaseProtectionOnQuit {
            _ = await firewallController.disableBlock()
            _ = await ClaudeProcessController.resumeClaude()
        }
    }

    // MARK: - Event-driven SCDynamicStore Reaction (Sub-second Kill Switch!)

    private func handleSystemNetworkChange(newProxy: SystemProxyStatus, changedKey: String) async {
        guard config.monitoringEnabled else { return }

        let proxyTurnedOff = lastKnownSystemProxyEnabled && !newProxy.isAnyEnabled
        lastKnownSystemProxyEnabled = newProxy.isAnyEnabled

        // While already protected under 5-minute interval auto-recovery, do not spam extra network probes on transient events
        if case .protected(_, _, let isManual, _, _) = state, !isManual && config.recoveryPolicy == .autoCheckEveryInterval {
            return
        }

        // Instant zero-wait kill switch if System Proxy just switched OFF while TUN is NOT active!
        if proxyTurnedOff && config.instantTripOnSystemProxyDisabled && config.checkProxyOffline {
            let tun = await TunInterfaceMonitor.inspect(clashTunReported: latestSnapshot.clashStatus.tunEnabled)
            if !tun.isTunActive && !state.isProtected {
                appendLog(.critical, title: "瞬时拦截：系统代理被关闭", detail: "SCDynamicStore 捕获到系统代理关闭（\(changedKey)）且无 TUN 接管，立即启动毫秒级断网保护！")
                await activateProtection(
                    reasonTitle: "系统代理突然关闭（瞬时拦截）",
                    reasonDetail: "检测到 macOS 系统代理开关关闭且无 Clash TUN 接管，已零延迟阻断 Claude 网络以防直连泄露。",
                    isManual: false
                )
                return
            }
        }

        appendLog(.info, title: "检测到系统网络变化", detail: "触发即时体检（\(changedKey)）")
        await runCheckCycle(triggerSource: "系统网络事件(\(changedKey))")
    }

    // MARK: - Protected 5-Minute Auto-Recovery Loop (Zero-Leak Two-Phase Verification)

    private func nextRecoveryDate() -> Date {
        let seconds = max(60.0, config.protectedRecheckIntervalMinutes * 60.0)
        return Date().addingTimeInterval(seconds)
    }

    private func startProtectedRecheckLoop() {
        recoveryRecheckTask?.cancel()
        recoveryRecheckTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let sleepSeconds = await self.secondsUntilNextRecheck()
                if sleepSeconds > 0 {
                    try? await Task.sleep(nanoseconds: UInt64(sleepSeconds * 1_000_000_000))
                }
                if Task.isCancelled { return }
                let stillProtected = await self.isInIntervalAutoRecoveryState()
                guard stillProtected else { return }
                let recovered = await self.performProtectedRecoveryCheck(triggerSource: "熔断后定时自动复检")
                if recovered { return }
            }
        }
    }

    private func secondsUntilNextRecheck() -> Double {
        if case .protected(_, _, _, _, let next) = state, let next {
            return max(1.0, next.timeIntervalSinceNow)
        }
        return max(60.0, config.protectedRecheckIntervalMinutes * 60.0)
    }

    private func isInIntervalAutoRecoveryState() -> Bool {
        if case .protected(_, _, let isManual, _, _) = state {
            return !isManual && config.recoveryPolicy == .autoCheckEveryInterval
        }
        return false
    }

    private func startProtectedRelaunchGuardLoop() {
        relaunchGuardTask?.cancel()
        relaunchGuardTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_500_000_000)
                if Task.isCancelled { return }
                guard let self else { return }
                let active = await self.enforceRelaunchGuardOnly()
                if !active { return }
            }
        }
    }

    private func enforceRelaunchGuardOnly() async -> Bool {
        guard state.isProtected else { return false }
        guard config.blockClaudeRelaunchWhileProtected else { return true }
        let proc = await ClaudeProcessController.inspectStatus()
        latestSnapshot.claudeProcess = proc
        if proc.isRunning {
            if config.claudeProcessAction == .terminate {
                _ = await ClaudeProcessController.terminateClaude()
                latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
                appendLog(.warning, title: "拦截 Claude 启动", detail: "保护期间检测到 Claude Desktop 启动，已自动关闭防止裸连。")
                emitUpdate()
            } else if config.claudeProcessAction == .freeze && !proc.isFrozen {
                _ = await ClaudeProcessController.freezeClaude()
                latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
                appendLog(.warning, title: "拦截新启动的 Claude 进程", detail: "保护期间检测到活跃 Claude 进程，已重新冻结。")
                emitUpdate()
            }
        }
        return true
    }

    @discardableResult
    private func performProtectedRecoveryCheck(triggerSource: String) async -> Bool {
        guard case .protected(let reason, let triggeredAt, let isManual, _, _) = state else {
            return false
        }
        guard !isProbing else { return false }
        isProbing = true
        defer { isProbing = false }

        // PHASE 1: Probe Proxy / TUN / Clash / Neutral Canary while Firewall & Process Freeze remain fully ON
        let systemProxy = SystemProxyMonitor.readCurrentProxyStatus()
        lastKnownSystemProxyEnabled = systemProxy.isAnyEnabled
        let clashStatus = await clashClient.inspect(config: config)
        let tunStatus = await TunInterfaceMonitor.inspect(clashTunReported: clashStatus.tunEnabled)

        var phase1Snapshot = await probeEngine.runFullProbe(
            config: config,
            systemProxy: systemProxy,
            tunStatus: tunStatus,
            clashStatus: clashStatus,
            isCurrentlyProtected: true
        )
        phase1Snapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        latestSnapshot = phase1Snapshot

        if let direct = phase1Snapshot.directIP {
            baseline.lastKnownDirectIP = direct
        }

        let phase1Assessment = RiskEvaluator.evaluate(snapshot: phase1Snapshot, config: config, baseline: baseline)
        latestAssessment = phase1Assessment

        if !phase1Assessment.isHealthy {
            let next = (!isManual && config.recoveryPolicy == .autoCheckEveryInterval) ? nextRecoveryDate() : nil
            state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: false, nextRecheckAt: next)
            appendLog(
                .warning,
                title: "\(triggerSource)：代理尚未恢复",
                detail: "\(phase1Assessment.summary)（保持断网保护，将在 \(Int(config.protectedRecheckIntervalMinutes)) 分钟后再次复检）",
                ip: phase1Snapshot.effectiveExitIP,
                country: phase1Snapshot.effectiveCountryCode
            )
            emitUpdate()
            return false
        }

        // PHASE 2 (Zero-Leak Real Claude Route Verification):
        // Because Claude Desktop is frozen (SIGSTOP) or not running, it CANNOT transmit any packets while we briefly
        // lift pf/hosts to verify the REAL claude.ai/cdn-cgi/trace + api.anthropic.com route!
        let proc = phase1Snapshot.claudeProcess
        let safeToProbeRealClaude = !proc.isRunning || proc.isFrozen

        if safeToProbeRealClaude && (config.enablePFFirewallBlock || config.enableHostsBlackhole) {
            _ = await firewallController.disableBlock()
            try? await Task.sleep(nanoseconds: 300_000_000)

            var phase2Snapshot = await probeEngine.runFullProbe(
                config: config,
                systemProxy: systemProxy,
                tunStatus: tunStatus,
                clashStatus: clashStatus,
                isCurrentlyProtected: false
            )
            phase2Snapshot.claudeProcess = await ClaudeProcessController.inspectStatus()

            // Evaluate against strict security rules (clear transient drift baseline since node may legitimately have been fixed)
            let recoveryBaseline = RiskBaseline(
                previousSafeExitIP: nil,
                previousSafeCountry: nil,
                lastKnownDirectIP: baseline.lastKnownDirectIP,
                hadTunPreviously: false
            )
            let phase2Assessment = RiskEvaluator.evaluate(snapshot: phase2Snapshot, config: config, baseline: recoveryBaseline)
            latestSnapshot = phase2Snapshot
            latestAssessment = phase2Assessment

            if !phase2Assessment.isHealthy {
                // Real claude.ai route STILL unhealthy -> immediately re-lock firewall while Claude stayed frozen!
                _ = await firewallController.enableBlock(config: config)
                firewallStatus = await firewallController.inspectStatus()
                let next = (!isManual && config.recoveryPolicy == .autoCheckEveryInterval) ? nextRecoveryDate() : nil
                state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: false, nextRecheckAt: next)
                appendLog(
                    .warning,
                    title: "\(triggerSource)：Claude 真实路由仍异常",
                    detail: "通用代理可用，但实测 claude.ai 未通过：\(phase2Assessment.summary)（Claude 全程保持冻结，已立即重新落锁，\(Int(config.protectedRecheckIntervalMinutes)) 分钟后复检）",
                    ip: phase2Snapshot.effectiveExitIP,
                    country: phase2Snapshot.effectiveCountryCode
                )
                emitUpdate()
                return false
            }
        } else {
            // Process is not frozen (user chose network-only mode): lift firewall only now that Phase 1 passed
            _ = await firewallController.disableBlock()
        }

        // BOTH PHASES PASSED -> Auto-release protection, unfreeze Claude, cancel 5-min timer, resume normal protection!
        recoveryRecheckTask?.cancel()
        recoveryRecheckTask = nil
        relaunchGuardTask?.cancel()
        relaunchGuardTask = nil

        let procRes = await ClaudeProcessController.resumeClaude()
        latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        firewallStatus = await firewallController.inspectStatus()
        consecutiveSoftFailures = 0
        consecutiveHealthyChecks = 0

        // Refresh safe baseline with verified route
        baseline.previousSafeExitIP = latestSnapshot.effectiveExitIP
        baseline.previousSafeCountry = latestSnapshot.effectiveCountryCode
        baseline.hadTunPreviously = latestSnapshot.tunStatus.isTunActive

        state = config.monitoringEnabled ? .safe : .paused
        let countryStr = CountryCatalog.displayName(for: latestSnapshot.effectiveCountryCode)
        let recoveredSummary = "出口 \(latestSnapshot.effectiveExitIP ?? "-") · \(countryStr) · 延迟 \(latestSnapshot.claudeTrace.latencyMs.map { "\($0)ms" } ?? "-")；\(procRes.message)"

        appendLog(
            .success,
            title: "\(triggerSource)通过 · 已自动解除熔断",
            detail: recoveredSummary,
            ip: latestSnapshot.effectiveExitIP,
            country: latestSnapshot.effectiveCountryCode
        )

        if config.monitoringEnabled {
            startPollingLoop()
        }

        emitUpdate(
            notifyAutoRecovered: true,
            autoRecoveredSummary: recoveredSummary
        )
        return true
    }

    // MARK: - Core Normal-State Polling & Evaluation Loop

    private func startPollingLoop() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let interval = await self.getPollIntervalNanoseconds()
                try? await Task.sleep(nanoseconds: interval)
                if Task.isCancelled { return }
                await self.runCheckCycle(triggerSource: "定时巡检")
            }
        }
    }

    private func getPollIntervalNanoseconds() -> UInt64 {
        let secs = max(1.5, min(60.0, config.pollIntervalSeconds))
        return UInt64(secs * 1_000_000_000)
    }

    private func runCheckCycle(triggerSource: String, forceEvenIfPaused: Bool = false) async {
        guard config.monitoringEnabled || forceEvenIfPaused else { return }
        guard !isProbing else { return }
        isProbing = true
        defer { isProbing = false }

        let systemProxy = SystemProxyMonitor.readCurrentProxyStatus()
        lastKnownSystemProxyEnabled = systemProxy.isAnyEnabled

        let clashStatus = await clashClient.inspect(config: config)
        let tunStatus = await TunInterfaceMonitor.inspect(clashTunReported: clashStatus.tunEnabled)

        var snapshot = await probeEngine.runFullProbe(
            config: config,
            systemProxy: systemProxy,
            tunStatus: tunStatus,
            clashStatus: clashStatus,
            isCurrentlyProtected: state.isProtected
        )
        snapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        latestSnapshot = snapshot

        // Periodically refresh resolved Anthropic IPs while unprotected so PF table stays up to date
        if !state.isProtected && Date().timeIntervalSince(lastDNSCacheRefresh) > 120 {
            await firewallController.cacheResolvedDomainIPs(domains: config.protectedDomains)
            lastDNSCacheRefresh = Date()
        }

        // Enforce relaunch block while protected if configured
        if state.isProtected && config.blockClaudeRelaunchWhileProtected && snapshot.claudeProcess.isRunning {
            if config.claudeProcessAction == .terminate {
                _ = await ClaudeProcessController.terminateClaude()
                latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
                appendLog(.warning, title: "拦截 Claude 启动", detail: "保护期间检测到 Claude Desktop 启动，已自动关闭防止裸连。")
            } else if config.claudeProcessAction == .freeze && !snapshot.claudeProcess.isFrozen {
                _ = await ClaudeProcessController.freezeClaude()
                latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
                appendLog(.warning, title: "拦截新启动的 Claude 进程", detail: "保护期间检测到活跃 Claude 进程，已重新冻结。")
            }
        }

        let assessment = RiskEvaluator.evaluate(snapshot: snapshot, config: config, baseline: baseline)
        latestAssessment = assessment

        if let direct = snapshot.directIP {
            baseline.lastKnownDirectIP = direct
        }

        switch state {
        case .paused:
            emitUpdate()

        case .wakeGuard:
            emitUpdate()

        case .protected(let reason, let triggeredAt, let isManual, _, let nextRecheck):
            if assessment.isHealthy {
                consecutiveHealthyChecks += 1
                if !isManual && config.recoveryPolicy == .autoAfterHealthyStreak && consecutiveHealthyChecks >= config.autoRecoveryHealthyStreak {
                    appendLog(.success, title: "代理已连续恢复安全", detail: "连续 \(consecutiveHealthyChecks) 次体检安全，按策略自动解除保护。", ip: snapshot.effectiveExitIP, country: snapshot.effectiveCountryCode)
                    await releaseProtection(alsoRelaunchClaude: false)
                    return
                } else {
                    state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: true, nextRecheckAt: nextRecheck)
                }
            } else {
                consecutiveHealthyChecks = 0
                state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: false, nextRecheckAt: nextRecheck)
            }
            emitUpdate()

        case .initializing, .safe, .warning:
            if assessment.hasCriticalTrip {
                consecutiveSoftFailures = 0
                let top = assessment.tripFindings.first
                await activateProtection(
                    reasonTitle: top?.title ?? "检测到高危代理泄露",
                    reasonDetail: top?.detail ?? "触发零延迟断网保护（来源：\(triggerSource)）",
                    isManual: false
                )
            } else if assessment.hasSoftTrip {
                consecutiveSoftFailures += 1
                let top = assessment.tripFindings.first
                let reason = top?.title ?? "代理探测异常"
                if consecutiveSoftFailures >= max(1, config.softFailureThreshold) {
                    consecutiveSoftFailures = 0
                    await activateProtection(
                        reasonTitle: reason,
                        reasonDetail: "\(top?.detail ?? "")（连续 \(config.softFailureThreshold) 次检测异常）",
                        isManual: false
                    )
                } else {
                    state = .warning(reason: reason, consecutiveFailures: consecutiveSoftFailures, threshold: config.softFailureThreshold)
                    appendLog(.warning, title: "网络波动预警 (\(consecutiveSoftFailures)/\(config.softFailureThreshold))", detail: "\(reason)：\(top?.detail ?? "")", ip: snapshot.effectiveExitIP, country: snapshot.effectiveCountryCode)
                    emitUpdate()
                }
            } else {
                let wasNotSafe = (state != .safe)
                consecutiveSoftFailures = 0
                state = .safe

                if let ip = snapshot.effectiveExitIP {
                    baseline.previousSafeExitIP = ip
                }
                if let country = snapshot.effectiveCountryCode {
                    baseline.previousSafeCountry = country
                }
                baseline.hadTunPreviously = snapshot.tunStatus.isTunActive

                if wasNotSafe {
                    let countryStr = CountryCatalog.displayName(for: snapshot.effectiveCountryCode)
                    appendLog(
                        .success,
                        title: "Claude 网络环境安全",
                        detail: "出口 \(snapshot.effectiveExitIP ?? "-") · \(countryStr) · 延迟 \(snapshot.claudeTrace.latencyMs.map { "\($0)ms" } ?? "-") · \(snapshot.activeRouteModeText)",
                        ip: snapshot.effectiveExitIP,
                        country: snapshot.effectiveCountryCode
                    )
                }
                emitUpdate()
            }
        }
    }

    // MARK: - Multi-Layer Kill Switch Activation

    private func activateProtection(reasonTitle: String, reasonDetail: String, isManual: Bool) async {
        var actionLogs: [String] = []

        // Layer 1: Process protection FIRST (sub-millisecond)
        switch config.claudeProcessAction {
        case .freeze:
            let outcome = await ClaudeProcessController.freezeClaude()
            actionLogs.append(outcome.message)
        case .terminate:
            let outcome = await ClaudeProcessController.terminateClaude()
            actionLogs.append(outcome.message)
        case .none:
            actionLogs.append("保持 Claude 进程运行（仅网络阻断）")
        }

        // Layer 2: Kernel pf firewall + active TCP/UDP state kill + /etc/hosts blackhole
        if config.enablePFFirewallBlock || config.enableHostsBlackhole {
            let fwRes = await firewallController.enableBlock(config: config)
            actionLogs.append(fwRes.message)
        }

        // Layer 3: Clash/Mihomo API kill active Claude connections
        if config.enableClashConnectionKill {
            let killed = await clashClient.closeClaudeConnections(config: config)
            if killed > 0 {
                actionLogs.append("已通过 Clash API 掐断 \(killed) 条活跃 Claude 代理连接")
            }
        }

        latestSnapshot.claudeProcess = await ClaudeProcessController.inspectStatus()
        firewallStatus = await firewallController.inspectStatus()
        consecutiveHealthyChecks = 0

        let useIntervalRecheck = !isManual && config.recoveryPolicy == .autoCheckEveryInterval
        let nextRecheckAt: Date? = useIntervalRecheck ? nextRecoveryDate() : nil

        if useIntervalRecheck {
            // Stop high-frequency polling while locked; run recovery check strictly every N minutes (default 5 min)
            pollTask?.cancel()
            pollTask = nil
            startProtectedRecheckLoop()
            startProtectedRelaunchGuardLoop()
            actionLogs.append("已启动每 \(Int(config.protectedRecheckIntervalMinutes)) 分钟自动复检，恢复正常后将自动解除熔断")
        } else {
            recoveryRecheckTask?.cancel()
            recoveryRecheckTask = nil
            relaunchGuardTask?.cancel()
            relaunchGuardTask = nil
        }

        state = .protected(
            reason: reasonTitle,
            triggeredAt: Date(),
            isManual: isManual,
            networkRecoveredNow: false,
            nextRecheckAt: nextRecheckAt
        )

        let fullDetail = "\(reasonDetail)\n执行动作：\(actionLogs.joined(separator: "；"))"
        appendLog(
            .critical,
            title: isManual ? "手动熔断保护已生效" : "触发断网保护：\(reasonTitle)",
            detail: fullDetail,
            ip: latestSnapshot.effectiveExitIP,
            country: latestSnapshot.effectiveCountryCode
        )

        emitUpdate(
            triggerAlert: !isManual && config.showFloatingEmergencyAlert,
            alertTitle: reasonTitle,
            alertDetail: fullDetail
        )
    }

    // MARK: - Audit Logging & Event Emission

    private func appendLog(
        _ level: AuditLevel,
        title: String,
        detail: String,
        ip: String? = nil,
        country: String? = nil
    ) {
        let event = AuditEvent(
            level: level,
            title: title,
            detail: detail,
            exitIP: ip,
            countryCode: country
        )
        auditEvents.insert(event, at: 0)
        if auditEvents.count > 1000 {
            auditEvents.removeLast(auditEvents.count - 1000)
        }
        Self.persistAuditEvents(auditEvents)
    }

    private static func loadPersistedAuditEvents() -> [AuditEvent] {
        guard let text = try? String(contentsOf: auditLogFileURL, encoding: .utf8) else {
            return []
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var loaded: [AuditEvent] = []
        for line in text.split(whereSeparator: \.isNewline) {
            if let data = line.data(using: .utf8),
               let ev = try? decoder.decode(AuditEvent.self, from: data) {
                loaded.append(ev)
            }
        }
        return loaded.sorted { $0.timestamp > $1.timestamp }
    }

    private static func persistAuditEvents(_ events: [AuditEvent]) {
        let url = auditLogFileURL
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let lines = events.prefix(1000).compactMap { ev -> String? in
                guard let data = try? encoder.encode(ev) else { return nil }
                return String(data: data, encoding: .utf8)
            }
            try lines.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
        } catch {
            // Non-fatal: keep in-memory logs
        }
    }

    private func emitUpdate(
        triggerAlert: Bool = false,
        alertTitle: String? = nil,
        alertDetail: String? = nil,
        notifyAutoRecovered: Bool = false,
        autoRecoveredSummary: String? = nil
    ) {
        let update = CoordinatorUpdate(
            state: state,
            snapshot: latestSnapshot,
            assessment: latestAssessment,
            firewallStatus: firewallStatus,
            config: config,
            latestEvent: auditEvents.first,
            shouldTriggerAlertPopup: triggerAlert,
            alertReasonTitle: alertTitle,
            alertReasonDetail: alertDetail,
            shouldNotifyAutoRecovered: notifyAutoRecovered,
            autoRecoveredSummary: autoRecoveredSummary
        )
        updateHandler?(update)
    }
}
