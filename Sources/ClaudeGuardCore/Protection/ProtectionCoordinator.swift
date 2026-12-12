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
}

public actor ProtectionCoordinator {
    private var config: ProtectionConfig
    private var state: ProtectionState = .initializing
    private var latestSnapshot = NetworkSnapshot()
    private var latestAssessment = RiskAssessment(findings: [])
    private var firewallStatus = FirewallRuntimeStatus()
    private var baseline = RiskBaseline()
    private var auditEvents: [AuditEvent] = []

    private let systemProxyMonitor = SystemProxyMonitor()
    private let clashClient = ClashControllerClient()
    private let probeEngine = NetworkProbeEngine()
    private let firewallController = FirewallController()

    private var pollTask: Task<Void, Never>?
    private var wakeGuardTask: Task<Void, Never>?
    private var isProbing = false
    private var consecutiveSoftFailures = 0
    private var consecutiveHealthyChecks = 0
    private var lastDNSCacheRefresh = Date.distantPast
    private var lastKnownSystemProxyEnabled = false

    private var updateHandler: (@Sendable (CoordinatorUpdate) -> Void)?

    public init(config: ProtectionConfig = ProtectionConfig.load()) {
        self.config = config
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

        appendLog(.info, title: "ClaudeGuard 启动", detail: "开始实时监测 macOS 代理与 Claude 网络路由（间隔 \(Int(config.pollIntervalSeconds))s）")

        if !config.monitoringEnabled {
            state = .paused
            emitUpdate()
            return
        }

        await runCheckCycle(triggerSource: "启动首次体检")
        startPollingLoop()
    }

    public func stop() {
        pollTask?.cancel()
        pollTask = nil
        wakeGuardTask?.cancel()
        wakeGuardTask = nil
        systemProxyMonitor.stopObserving()
    }

    public func updateConfig(_ newConfig: ProtectionConfig) async {
        let intervalChanged = newConfig.pollIntervalSeconds != config.pollIntervalSeconds
        let monitoringChanged = newConfig.monitoringEnabled != config.monitoringEnabled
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
                state = .paused
                appendLog(.warning, title: "已暂停监控", detail: "用户手动暂停了实时网络监测")
                emitUpdate()
            }
            return
        }

        if intervalChanged && config.monitoringEnabled {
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

    public func refreshNow() async {
        await runCheckCycle(triggerSource: "手动立即体检")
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
        }
    }

    public func handleSystemWake() async {
        guard config.monitoringEnabled && config.enableWakeFromSleepGuard else { return }
        if case .protected = state { return }

        let duration = max(2, Int(config.wakeGuardDurationSeconds.rounded()))
        appendLog(.warning, title: "检测到系统休眠唤醒", detail: "自动开启 \(duration) 秒瞬态保护窗，防止唤醒瞬间代理未就绪导致 Claude 直连泄露")

        // Immediately lock network + freeze Claude for the wake grace window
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
                reasonDetail: top?.detail ?? "已自动转入持续断网保护状态，请检查 Clash 后解除。",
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

    // MARK: - Core Polling & Evaluation Loop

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

    private func runCheckCycle(triggerSource: String) async {
        guard config.monitoringEnabled else { return }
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

        // Update direct IP baseline whenever known
        if let direct = snapshot.directIP {
            baseline.lastKnownDirectIP = direct
        }

        switch state {
        case .paused:
            break

        case .wakeGuard:
            // Wake guard countdown owns state transition
            emitUpdate()

        case .protected(let reason, let triggeredAt, let isManual, _):
            if assessment.isHealthy {
                consecutiveHealthyChecks += 1
                if !isManual && config.recoveryPolicy == .autoAfterHealthyStreak && consecutiveHealthyChecks >= config.autoRecoveryHealthyStreak {
                    appendLog(.success, title: "代理已连续恢复安全", detail: "连续 \(consecutiveHealthyChecks) 次体检安全，按策略自动解除保护。", ip: snapshot.effectiveExitIP, country: snapshot.effectiveCountryCode)
                    await releaseProtection(alsoRelaunchClaude: false)
                    return
                } else {
                    state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: true)
                }
            } else {
                consecutiveHealthyChecks = 0
                state = .protected(reason: reason, triggeredAt: triggeredAt, isManual: isManual, networkRecoveredNow: false)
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
                // Healthy!
                let wasNotSafe = (state != .safe)
                consecutiveSoftFailures = 0
                state = .safe

                // Record safe baseline for subsequent drift detection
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

        // Layer 1: Process protection FIRST (sub-millisecond, instantly stops traffic even via bad proxy nodes!)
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

        state = .protected(
            reason: reasonTitle,
            triggeredAt: Date(),
            isManual: isManual,
            networkRecoveredNow: false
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
        if auditEvents.count > 500 {
            auditEvents.removeLast(auditEvents.count - 500)
        }
    }

    private func emitUpdate(
        triggerAlert: Bool = false,
        alertTitle: String? = nil,
        alertDetail: String? = nil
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
            alertReasonDetail: alertDetail
        )
        updateHandler?(update)
    }
}
