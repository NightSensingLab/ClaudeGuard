import SwiftUI
import ClaudeGuardCore

struct MonitorTabView: View {
    @ObservedObject var vm: GuardViewModel
    let onJumpToSystem: () -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                heroBanner
                if !vm.firewallStatus.isReadyForZeroPromptKillSwitch {
                    firewallInstallPromptBanner
                }
                topologyCard
                probeGrid
                latencyChartCard
                activeClashConnectionsCard
            }
            .padding(20)
        }
    }

    private var heroBanner: some View {
        HStack(spacing: 16) {
            ZStack {
                Circle()
                    .fill(vm.accentColor.opacity(0.18))
                    .frame(width: 58, height: 58)
                Image(systemName: vm.statusSymbolName)
                    .font(.system(size: 28, weight: .bold))
                    .foregroundStyle(vm.accentColor)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(vm.state.statusTitle)
                    .font(.system(size: 19, weight: .bold))
                Text(heroSubtitle)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer()

            HStack(spacing: 8) {
                Button {
                    vm.refreshNow()
                } label: {
                    Label("立即体检", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)

                if vm.state.isProtected {
                    Button {
                        vm.releaseProtection(alsoRelaunchClaude: false)
                    } label: {
                        Label("解除保护", systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                } else {
                    Button {
                        vm.triggerManualProtection()
                    } label: {
                        Label("立即熔断", systemImage: "hand.raised.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                }
            }
        }
        .padding(16)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(vm.accentColor.opacity(0.09))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(vm.accentColor.opacity(0.32), lineWidth: 1.2)
                )
        )
    }

    private var heroSubtitle: String {
        switch vm.state {
        case .protected(let reason, let at, _, let recovered):
            let timeStr = DateFormatter.localizedString(from: at, dateStyle: .none, timeStyle: .medium)
            if recovered {
                return "于 \(timeStr) 熔断（\(reason)）。当前探测显示代理已恢复安全，确认无误后点击右侧「解除保护」。"
            }
            return "于 \(timeStr) 触发断网保护：\(reason)。Claude 出站已被阻断，防止直连或脏 IP 封号。"
        case .safe:
            let country = CountryCatalog.displayName(for: vm.snapshot.effectiveCountryCode)
            let ip = vm.snapshot.effectiveExitIP ?? "-"
            let latency = vm.snapshot.claudeTrace.latencyMs.map { "\($0) ms" } ?? "-"
            return "出口 \(ip) · \(country) · 延迟 \(latency) · 最近体检 \(DateFormatter.localizedString(from: vm.snapshot.timestamp, dateStyle: .none, timeStyle: .medium))"
        case .warning(let reason, let c, let t):
            return "检测到波动（第 \(c)/\(t) 次）：\(reason)。如持续异常将自动熔断。"
        case .wakeGuard(let sec):
            return "休眠唤醒保护窗倒计时 \(sec) 秒，确保 Clash 代理就绪后再放行 Claude Desktop。"
        case .paused:
            return "实时监控已暂停。点击菜单栏或右上角随时恢复。"
        case .initializing:
            return "正在执行首次代理与 Claude 链路探测..."
        }
    }

    private var firewallInstallPromptBanner: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 18))
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("pf 内核防火墙免密守护组件尚未安装")
                    .font(.system(size: 13, weight: .semibold))
                Text("当前仍可执行 Claude 进程冻结/退出与 Clash 断链保护；安装一次性守护组件后，可叠加内核级 pf 防火墙 + Hosts 双保险毫秒级静默熔断。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("前往一键安装") {
                onJumpToSystem()
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(Color.orange.opacity(0.10))
                .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(Color.orange.opacity(0.30)))
        )
    }

    private var topologyCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Claude 实时流量拓扑", systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                if let ip = vm.snapshot.effectiveExitIP {
                    Button {
                        if vm.config.lockedExitIP == ip { vm.clearLockedIP() } else { vm.lockCurrentIP() }
                    } label: {
                        Label(vm.config.lockedExitIP == ip ? "已锁定出口 IP（点击解除）" : "锁定当前出口 IP", systemImage: vm.config.lockedExitIP == ip ? "lock.fill" : "lock.open")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            HStack(spacing: 0) {
                topologyNode(
                    icon: vm.snapshot.claudeProcess.isFrozen ? "snowflake" : "desktopcomputer",
                    title: "Claude Desktop",
                    subtitle: vm.snapshot.claudeProcess.summaryText,
                    tint: vm.snapshot.claudeProcess.isFrozen ? .cyan : (vm.snapshot.claudeProcess.isRunning ? .blue : .secondary)
                )

                topologyConnector(blocked: vm.state.isProtected, healthy: !vm.state.isProtected && (vm.snapshot.systemProxy.isAnyEnabled || vm.snapshot.tunStatus.isTunActive))

                topologyNode(
                    icon: "arrow.triangle.branch",
                    title: vm.snapshot.clashStatus.isConnected ? "Clash / Mihomo" : "本地代理通道",
                    subtitle: vm.snapshot.clashStatus.effectiveNodeName ?? vm.snapshot.activeRouteModeText,
                    tint: (vm.snapshot.systemProxy.isAnyEnabled || vm.snapshot.tunStatus.isTunActive) && vm.snapshot.clashStatus.mode != "direct" ? .green : .red
                )

                topologyConnector(blocked: vm.state.isProtected, healthy: vm.snapshot.claudeTrace.reachable && vm.assessment.isHealthy)

                topologyNode(
                    icon: "globe",
                    title: CountryCatalog.displayName(for: vm.snapshot.effectiveCountryCode),
                    subtitle: vm.snapshot.effectiveExitIP ?? "无出口 IP",
                    tint: vm.assessment.isHealthy ? .green : .red
                )

                topologyConnector(blocked: vm.state.isProtected, healthy: vm.snapshot.apiHealth.reachable && !vm.snapshot.apiHealth.isGeoBlocked)

                topologyNode(
                    icon: "sparkles",
                    title: "Anthropic / Claude",
                    subtitle: vm.snapshot.apiHealth.isGeoBlocked
                        ? "风控受限 (\(vm.snapshot.apiHealth.statusCode ?? 403))"
                        : (vm.snapshot.claudeTrace.reachable ? "可达 (\(vm.snapshot.claudeTrace.latencyMs ?? 0)ms)" : "已阻断 / 不可达"),
                    tint: vm.state.isProtected ? .red : (vm.snapshot.apiHealth.isGeoBlocked ? .red : (vm.snapshot.claudeTrace.reachable ? .green : .orange))
                )
            }
        }
        .padding(14)
        .background(cardBackground)
    }

    private func topologyNode(icon: String, title: String, subtitle: String, tint: Color) -> some View {
        VStack(spacing: 6) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(tint.opacity(0.14))
                    .frame(width: 40, height: 40)
                Image(systemName: icon)
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(tint)
            }
            Text(title)
                .font(.system(size: 11, weight: .bold))
                .lineLimit(1)
            Text(subtitle)
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .padding(.horizontal, 6)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.03)))
    }

    private func topologyConnector(blocked: Bool, healthy: Bool) -> some View {
        VStack(spacing: 2) {
            if blocked {
                Image(systemName: "xmark.octagon.fill")
                    .font(.system(size: 12))
                    .foregroundStyle(.red)
            }
            Rectangle()
                .fill(blocked ? Color.red : (healthy ? Color.green.opacity(0.7) : Color.orange.opacity(0.7)))
                .frame(width: 34, height: 2)
        }
        .padding(.horizontal, 2)
    }

    private var probeGrid: some View {
        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
            probeCard(
                title: "系统代理 & TUN",
                icon: "network",
                statusOK: (vm.snapshot.systemProxy.isAnyEnabled && vm.snapshot.proxyPortReachable) || vm.snapshot.tunStatus.isTunActive,
                primary: vm.snapshot.activeRouteModeText,
                secondary: "端口探活：\(vm.snapshot.proxyPortReachable ? "正常" : "无响应") · 默认网卡：\(vm.snapshot.tunStatus.defaultRouteInterface ?? "-")"
            )

            probeCard(
                title: "Claude 出口 Trace",
                icon: "location.viewfinder",
                statusOK: vm.snapshot.claudeTrace.reachable && !vm.assessment.findings.contains(where: { $0.category == .blockedCountry || $0.category == .nonWhitelistedCountry }),
                primary: "\(CountryCatalog.flag(for: vm.snapshot.effectiveCountryCode)) \(vm.snapshot.effectiveExitIP ?? "-")",
                secondary: "\(vm.snapshot.geoEnrichment?.org ?? "Cloudflare 节点 \(vm.snapshot.claudeTrace.colo ?? "-")") · \(vm.snapshot.claudeTrace.tlsVersion ?? "-")"
            )

            probeCard(
                title: "防直连 & IPv6 泄露",
                icon: "eye.trianglebadge.exclamationmark",
                statusOK: !vm.assessment.findings.contains(where: { $0.category == .directIPLeak || $0.category == .ipv6Leak }),
                primary: vm.snapshot.directIP.map { "直连 IP：\($0)" } ?? "直连 IP：TUN 模式/待采集",
                secondary: vm.snapshot.tunStatus.hasPublicIPv6OnPhysicalInterface
                    ? "物理网卡有公网 IPv6 (\(vm.snapshot.tunStatus.physicalIPv6Addresses.count))"
                    : "未检测到物理网卡公网 IPv6"
            )

            probeCard(
                title: "Anthropic API 健康",
                icon: "bolt.shield",
                statusOK: vm.snapshot.apiHealth.reachable && !vm.snapshot.apiHealth.isGeoBlocked,
                primary: vm.snapshot.apiHealth.isGeoBlocked
                    ? "风控拦截 HTTP \(vm.snapshot.apiHealth.statusCode ?? 403)"
                    : (vm.snapshot.apiHealth.statusCode.map { "HTTP \($0) · 正常" } ?? "待探测"),
                secondary: "端点：api.anthropic.com · 延迟：\(vm.snapshot.apiHealth.latencyMs.map { "\($0)ms" } ?? "-")"
            )

            probeCard(
                title: "Clash / Mihomo 联动",
                icon: "point.topleft.down.to.point.bottomright.curvepath",
                statusOK: vm.snapshot.clashStatus.isConnected && vm.snapshot.clashStatus.mode != "direct" && !vm.snapshot.clashStatus.activeClaudeConnections.contains(where: \.isDirect),
                primary: vm.snapshot.clashStatus.isConnected
                    ? "模式：\((vm.snapshot.clashStatus.mode ?? "-").uppercased())"
                    : "未连接到控制器",
                secondary: vm.snapshot.clashStatus.isConnected
                    ? "接口：\(vm.snapshot.clashStatus.endpointDescription) · 活跃连接 \(vm.snapshot.clashStatus.totalActiveConnections)"
                    : (vm.snapshot.clashStatus.errorMessage ?? "未检测到控制端口")
            )

            probeCard(
                title: "DNS 解析防污染",
                icon: "server.rack",
                statusOK: !vm.snapshot.dnsInspection.isSuspectedPollution,
                primary: vm.snapshot.dnsInspection.detail,
                secondary: "claude.ai → \(vm.snapshot.dnsInspection.claudeResolvedIPs.prefix(2).joined(separator: ", "))"
            )
        }
    }

    private func probeCard(title: String, icon: String, statusOK: Bool, primary: String, secondary: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(title, systemImage: icon)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Circle()
                    .fill(statusOK ? Color.green : Color.red)
                    .frame(width: 8, height: 8)
            }
            Text(primary)
                .font(.system(size: 13, weight: .bold))
                .lineLimit(1)
                .truncationMode(.middle)
            Text(secondary)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground)
    }

    private var latencyChartCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Claude 链路实时延迟趋势", systemImage: "chart.xyaxis.line")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                if let last = vm.latencyHistory.last {
                    Text("当前 \(last.latencyMs) ms · 样本 \(vm.latencyHistory.count)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }

            if vm.latencyHistory.count < 2 {
                Text("正在收集延迟样本...")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 84)
            } else {
                LatencySparklineView(samples: vm.latencyHistory)
                    .frame(height: 92)
            }
        }
        .padding(14)
        .background(cardBackground)
    }

    private var activeClashConnectionsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Clash 中正在进行的 Claude 实时连接", systemImage: "list.bullet.rectangle.portrait")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Text("\(vm.snapshot.clashStatus.activeClaudeConnections.count) 条连接")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
            }

            if !vm.snapshot.clashStatus.isConnected {
                Text("未连接 Clash / Mihomo 控制器，无法透视单条连接代理链。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            } else if vm.snapshot.clashStatus.activeClaudeConnections.isEmpty {
                Text("当前无活跃的 claude.ai / anthropic.com 连接。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 6) {
                    ForEach(vm.snapshot.clashStatus.activeClaudeConnections.prefix(12)) { conn in
                        HStack {
                            Circle()
                                .fill(conn.isDirect ? Color.red : Color.green)
                                .frame(width: 7, height: 7)
                            Text(conn.host)
                                .font(.system(size: 12, weight: .medium, design: .monospaced))
                            Spacer()
                            Text(conn.rule)
                                .font(.system(size: 10))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.secondary.opacity(0.14)))
                            Text(conn.displayChain)
                                .font(.system(size: 11))
                                .foregroundStyle(conn.isDirect ? .red : .primary)
                        }
                        .padding(.vertical, 4)
                        .padding(.horizontal, 8)
                        .background(RoundedRectangle(cornerRadius: 6).fill(conn.isDirect ? Color.red.opacity(0.1) : Color.primary.opacity(0.03)))
                    }
                }
            }
        }
        .padding(14)
        .background(cardBackground)
    }

    private var cardBackground: some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(Color(nsColor: .controlBackgroundColor))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
            )
    }
}

struct LatencySparklineView: View {
    let samples: [LatencySample]

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(120, samples.map(\.latencyMs).max() ?? 200)
            let width = geo.size.width
            let height = geo.size.height
            let stepX = samples.count > 1 ? width / CGFloat(samples.count - 1) : width

            ZStack {
                // Horizontal guide lines
                VStack {
                    Divider().opacity(0.35)
                    Spacer()
                    Divider().opacity(0.35)
                    Spacer()
                    Divider().opacity(0.35)
                }

                // Gradient area fill
                Path { path in
                    for (idx, sample) in samples.enumerated() {
                        let x = CGFloat(idx) * stepX
                        let ratio = CGFloat(sample.latencyMs) / CGFloat(maxVal)
                        let y = height - (ratio * (height - 14)) - 7
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: height))
                            path.addLine(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                    path.addLine(to: CGPoint(x: width, y: height))
                    path.closeSubpath()
                }
                .fill(
                    LinearGradient(
                        colors: [Color.green.opacity(0.26), Color.green.opacity(0.02)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

                // Line stroke
                Path { path in
                    for (idx, sample) in samples.enumerated() {
                        let x = CGFloat(idx) * stepX
                        let ratio = CGFloat(sample.latencyMs) / CGFloat(maxVal)
                        let y = height - (ratio * (height - 14)) - 7
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                }
                .stroke(Color.green, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
            }
        }
    }
}
