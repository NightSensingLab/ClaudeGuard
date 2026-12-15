import SwiftUI
import AppKit
import ClaudeGuardCore

struct MenuBarPopoverView: View {
    @ObservedObject var vm: GuardViewModel
    let onOpenDashboard: () -> Void
    let onRequestQuit: () -> Void

    var body: some View {
        VStack(spacing: 12) {
            statusHeaderCard
            routeSummaryCard
            claudeProcessCard
            if !vm.assessment.findings.isEmpty {
                findingsCompactBox
            }
            actionFooter
        }
        .padding(14)
        .frame(width: 376)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var statusHeaderCard: some View {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(vm.accentColor.opacity(0.18))
                    .frame(width: 44, height: 44)
                Image(systemName: vm.statusSymbolName)
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(vm.accentColor)
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(vm.state.statusTitle)
                    .font(.system(size: 14, weight: .bold))
                    .lineLimit(2)
                Text(subtitleText)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer()

            Button {
                vm.refreshNow()
            } label: {
                if vm.isManualChecking {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .semibold))
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(vm.isManualChecking)
            .help("立即执行全链路体检")
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(vm.accentColor.opacity(0.08))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(vm.accentColor.opacity(0.28), lineWidth: 1)
                )
        )
    }

    private var subtitleText: String {
        switch vm.state {
        case .protected(let reason, _, let isManual, let recovered, _):
            if recovered {
                return "原触发原因：\(reason)（当前代理已检测安全）"
            }
            if !isManual, let countdown = vm.recoveryCountdownText {
                return "\(reason) · \(countdown) 后自动复检"
            }
            return reason
        case .safe:
            let node = vm.snapshot.clashStatus.effectiveNodeName ?? vm.snapshot.activeRouteModeText
            return "当前节点：\(node)"
        case .warning(let reason, _, _):
            return reason
        case .wakeGuard:
            return "唤醒期间临时锁定 Claude，确保代理就绪后放行"
        case .paused:
            return "点击下方恢复实时监测"
        case .initializing:
            return "正在探测代理端口与 claude.ai 出口路由..."
        }
    }

    private var routeSummaryCard: some View {
        VStack(spacing: 8) {
            HStack {
                Label("Claude 路由出口", systemImage: "globe.asia.australia.fill")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let colo = vm.snapshot.claudeTrace.colo {
                    Text("CF \(colo)")
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.secondary.opacity(0.14)))
                }
                if let ms = vm.snapshot.claudeTrace.latencyMs {
                    Text("\(ms) ms")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(ms < 300 ? .green : (ms < 800 ? .orange : .red))
                }
            }

            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(CountryCatalog.displayName(for: vm.snapshot.effectiveCountryCode))
                        .font(.system(size: 15, weight: .bold))
                    HStack(spacing: 6) {
                        Text(vm.snapshot.effectiveExitIP ?? "暂无出口 IP")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(.secondary)
                        if let locked = vm.config.lockedExitIP, !locked.isEmpty {
                            Label("已锁定", systemImage: "lock.fill")
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.blue)
                        }
                    }
                    if let org = vm.snapshot.geoEnrichment?.org {
                        Text(org)
                            .font(.system(size: 10))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                if let ip = vm.snapshot.effectiveExitIP {
                    Button {
                        if vm.config.lockedExitIP == ip {
                            vm.clearLockedIP()
                        } else {
                            vm.lockCurrentIP()
                        }
                    } label: {
                        Image(systemName: vm.config.lockedExitIP == ip ? "lock.open" : "lock")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help(vm.config.lockedExitIP == ip ? "解除当前出口 IP 锁定" : "锁定当前出口 IP（跳变即熔断）")
                }
            }

            Divider()

            HStack(spacing: 8) {
                miniInfoPill(
                    label: "代理模式",
                    value: vm.snapshot.activeRouteModeText,
                    ok: vm.snapshot.systemProxy.isAnyEnabled || vm.snapshot.tunStatus.isTunActive
                )
                miniInfoPill(
                    label: "直连对比",
                    value: directCompareText,
                    ok: directCompareOK
                )
            }

            HStack(spacing: 8) {
                miniInfoPill(
                    label: "Clash 联动",
                    value: vm.snapshot.clashStatus.isConnected
                        ? "\((vm.snapshot.clashStatus.mode ?? "rule").uppercased()) · \(vm.snapshot.clashStatus.effectiveNodeName ?? "在线")"
                        : "未连接控制端",
                    ok: vm.snapshot.clashStatus.isConnected && vm.snapshot.clashStatus.mode != "direct"
                )
                miniInfoPill(
                    label: "内核防火墙",
                    value: vm.firewallStatus.isAnyBlockActive
                        ? "阻断生效中"
                        : (vm.firewallStatus.isReadyForZeroPromptKillSwitch ? "免密就绪" : "待安装组件"),
                    ok: vm.firewallStatus.isReadyForZeroPromptKillSwitch
                )
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                )
        )
    }

    private var directCompareText: String {
        guard let direct = vm.snapshot.directIP else { return "待获取直连 IP" }
        if let exit = vm.snapshot.effectiveExitIP, exit == direct {
            return "⚠️ 与直连相同!"
        }
        return "已隔离 (\(direct))"
    }

    private var directCompareOK: Bool {
        guard let direct = vm.snapshot.directIP, let exit = vm.snapshot.effectiveExitIP else { return true }
        return direct != exit
    }

    private func miniInfoPill(label: String, value: String, ok: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Circle()
                    .fill(ok ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text(label)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.system(size: 11, weight: .medium))
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(7)
        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.primary.opacity(0.04)))
    }

    private var claudeProcessCard: some View {
        HStack {
            Image(systemName: vm.snapshot.claudeProcess.isFrozen ? "snowflake" : "desktopcomputer")
                .foregroundStyle(vm.snapshot.claudeProcess.isFrozen ? .cyan : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text("Claude Desktop")
                    .font(.system(size: 12, weight: .semibold))
                Text(vm.snapshot.claudeProcess.summaryText)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if vm.snapshot.claudeProcess.isRunning {
                if vm.snapshot.claudeProcess.isFrozen {
                    Button("解冻") { vm.resumeClaude() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                } else {
                    Button("冻结") { vm.freezeClaude() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                }
            } else {
                Button("启动") { vm.launchClaude() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(vm.state.isProtected)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Color.primary.opacity(0.08)))
        )
    }

    private var findingsCompactBox: some View {
        VStack(alignment: .leading, spacing: 5) {
            ForEach(vm.assessment.findings.prefix(3)) { finding in
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: finding.severity >= .softTrip ? "exclamationmark.triangle.fill" : "info.circle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(finding.severity >= .softTrip ? .red : .orange)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(finding.title)
                            .font(.system(size: 11, weight: .semibold))
                        Text(finding.detail)
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(9)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Color.orange.opacity(0.09))
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Color.orange.opacity(0.25)))
        )
    }

    private var actionFooter: some View {
        VStack(spacing: 8) {
            if vm.state.isProtected {
                Button {
                    vm.releaseProtection(alsoRelaunchClaude: false)
                } label: {
                    Label("解除断网保护并恢复 Claude", systemImage: "lock.open.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .controlSize(.large)
            } else {
                Button {
                    vm.triggerManualProtection()
                } label: {
                    Label("一键立即断网保护", systemImage: "hand.raised.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.large)
            }

            HStack {
                Button {
                    onOpenDashboard()
                } label: {
                    Label("打开主控台", systemImage: "macwindow")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    vm.togglePauseMonitoring()
                } label: {
                    Label(vm.config.monitoringEnabled ? "暂停监控" : "恢复监控", systemImage: vm.config.monitoringEnabled ? "pause.fill" : "play.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Button("退出") {
                    onRequestQuit()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            }
        }
    }
}
