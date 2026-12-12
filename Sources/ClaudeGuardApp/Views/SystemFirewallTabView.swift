import SwiftUI
import ClaudeGuardCore

struct SystemFirewallTabView: View {
    @ObservedObject var vm: GuardViewModel

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                firewallSetupCard
                drillAndProcessCard
                launchAndDomainsCard
            }
            .padding(20)
        }
        .onAppear { vm.refreshFirewallStatus() }
    }

    private var firewallSetupCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("macOS 内核 pf 防火墙免密守护组件", systemImage: "lock.shield.fill")
                    .font(.system(size: 14, weight: .bold))
                Spacer()
                HStack(spacing: 6) {
                    Circle()
                        .fill(vm.firewallStatus.isReadyForZeroPromptKillSwitch ? Color.green : Color.orange)
                        .frame(width: 8, height: 8)
                    Text(vm.firewallStatus.isReadyForZeroPromptKillSwitch ? "免密就绪 · 毫秒级生效" : "未安装")
                        .font(.system(size: 12, weight: .semibold))
                }
            }

            VStack(alignment: .leading, spacing: 12) {
                Text("为了在检测到代理泄露的瞬间毫秒级执行 pf 防火墙阻断、掐断现存 TCP/UDP 连接（pfctl -k）与 /etc/hosts 兜底而无需弹窗等待输入密码，ClaudeGuard 提供了一个最小权限的 root 只读脚本（/usr/local/libexec/claudeguard-pf-helper）和独立锚点（com.claudeguard）。")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 14) {
                    statusPill(label: "守护脚本", ok: vm.firewallStatus.helperInstalled, text: vm.firewallStatus.helperInstalled ? "已安装" : "未安装")
                    statusPill(label: "免密授权", ok: vm.firewallStatus.sudoersInstalled, text: vm.firewallStatus.sudoersInstalled ? "已就绪" : "未授权")
                    statusPill(label: "pf 阻断规则", ok: !vm.firewallStatus.pfAnchorActive, text: vm.firewallStatus.pfAnchorActive ? "拦截生效中 (\(vm.firewallStatus.blockedIPCount) 条)" : "待命放行")
                    statusPill(label: "Hosts 黑洞", ok: !vm.firewallStatus.hostsBlackholeActive, text: vm.firewallStatus.hostsBlackholeActive ? "屏蔽生效中" : "待命放行")
                }

                HStack(spacing: 10) {
                    Button {
                        vm.installFirewallHelper()
                    } label: {
                        Label(vm.firewallStatus.isReadyForZeroPromptKillSwitch ? "重新安装 / 修复组件" : "一键安装 pf 防火墙守护组件", systemImage: "wrench.and.screwdriver.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(vm.isWorkingOnFirewall)

                    if vm.firewallStatus.helperInstalled {
                        Button(role: .destructive) {
                            vm.uninstallFirewallHelper()
                        } label: {
                            Label("彻底卸载并恢复系统配置", systemImage: "trash")
                        }
                        .buttonStyle(.bordered)
                        .disabled(vm.isWorkingOnFirewall)
                    }

                    Button("刷新状态") { vm.refreshFirewallStatus() }
                        .buttonStyle(.bordered)

                    if vm.isWorkingOnFirewall {
                        ProgressView().controlSize(.small)
                    }
                }

                if let msg = vm.firewallActionFeedback {
                    Text(msg)
                        .font(.system(size: 11))
                        .foregroundStyle(.blue)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 7).fill(Color.blue.opacity(0.08)))
                }
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private var drillAndProcessCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("断网演练与 Claude Desktop 进程快捷控制", systemImage: "testtube.2")
                .font(.system(size: 14, weight: .bold))

            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("5 秒安全熔断演练")
                            .font(.system(size: 13, weight: .semibold))
                        Text("模拟一次完整熔断（执行防火墙 + 冻结 Claude），5 秒后自动解除并恢复，验证保护链条工作正常。")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        vm.runFiveSecondDrill()
                    } label: {
                        Label("开始 5 秒演练", systemImage: "play.shield")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .disabled(vm.state.isProtected)
                }

                Divider()

                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Claude Desktop 实时进程控制")
                            .font(.system(size: 13, weight: .semibold))
                        Text("当前状态：\(vm.snapshot.claudeProcess.summaryText)")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("冻结 (SIGSTOP)") { vm.freezeClaude() }
                        .buttonStyle(.bordered)
                        .disabled(!vm.snapshot.claudeProcess.isRunning || vm.snapshot.claudeProcess.isFrozen)
                    Button("解冻 (SIGCONT)") { vm.resumeClaude() }
                        .buttonStyle(.bordered)
                        .disabled(!vm.snapshot.claudeProcess.isFrozen)
                    Button("关闭 Claude") { vm.terminateClaude() }
                        .buttonStyle(.bordered)
                        .disabled(!vm.snapshot.claudeProcess.isRunning)
                    Button("打开 Claude") { vm.launchClaude() }
                        .buttonStyle(.bordered)
                        .disabled(vm.state.isProtected)
                }
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private var launchAndDomainsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("开机自启与受保护 Anthropic 目标清单", systemImage: "list.bullet.indent")
                .font(.system(size: 14, weight: .bold))

            VStack(alignment: .leading, spacing: 10) {
                Toggle("登录 macOS 时自动启动 ClaudeGuard（常驻菜单栏后台守护）", isOn: Binding(
                    get: { vm.launchAtLoginEnabled },
                    set: { vm.setLaunchAtLogin($0) }
                ))
                .toggleStyle(.switch)

                Divider()

                Text("受保护 Anthropic 官方网段 (pf 内核精准阻断，零误伤其他网站)：")
                    .font(.system(size: 12, weight: .semibold))
                Text(vm.config.protectedCIDRs.joined(separator: "   "))
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                Text("受保护 Claude / Anthropic 全系域名（动态解析 IP 注入 pf + Hosts 兜底）：")
                    .font(.system(size: 12, weight: .semibold))
                    .padding(.top, 4)
                Text(vm.config.protectedDomains.joined(separator: ", "))
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private func statusPill(label: String, ok: Bool, text: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
            HStack(spacing: 5) {
                Circle()
                    .fill(ok ? Color.green : Color.orange)
                    .frame(width: 6, height: 6)
                Text(text)
                    .font(.system(size: 11, weight: .semibold))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.04)))
    }

    private var cardBg: some View {
        RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(Color(nsColor: .controlBackgroundColor))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.08)))
    }
}
