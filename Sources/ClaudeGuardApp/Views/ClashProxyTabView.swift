import SwiftUI
import ClaudeGuardCore

struct ClashProxyTabView: View {
    @ObservedObject var vm: GuardViewModel

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                clashControllerCard
                systemProxyCard
                tunAndIPv6Card
                customProxyOverrideCard
            }
            .padding(20)
        }
        .onAppear { vm.syncFormFieldsFromConfig(vm.config) }
    }

    private var clashControllerCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Clash / Mihomo 控制器深度联动", systemImage: "bolt.horizontal.circle.fill")
                    .font(.system(size: 14, weight: .bold))
                Spacer()
                HStack(spacing: 6) {
                    Circle()
                        .fill(vm.snapshot.clashStatus.isConnected ? Color.green : Color.orange)
                        .frame(width: 8, height: 8)
                    Text(vm.snapshot.clashStatus.isConnected ? "已连接：\(vm.snapshot.clashStatus.endpointDescription)" : "未连接")
                        .font(.system(size: 12, weight: .semibold))
                }
            }

            VStack(alignment: .leading, spacing: 10) {
                if vm.snapshot.clashStatus.isConnected {
                    HStack(spacing: 16) {
                        infoBadge(title: "运行模式", value: (vm.snapshot.clashStatus.mode ?? "-").uppercased())
                        infoBadge(title: "Mixed 端口", value: vm.snapshot.clashStatus.mixedPort.map(String.init) ?? "-")
                        infoBadge(title: "TUN 状态", value: vm.snapshot.clashStatus.tunEnabled ? "开启 (\(vm.snapshot.clashStatus.tunDevice ?? "utun"))" : "关闭")
                        infoBadge(title: "Claude 策略组", value: vm.snapshot.clashStatus.activeClaudeGroup ?? "自动匹配")
                        infoBadge(title: "当前节点", value: vm.snapshot.clashStatus.effectiveNodeName ?? "-")
                    }
                } else {
                    Text("支持自动发现 Clash Party (Mihomo Party) / Clash Verge Rev 的 Unix Socket 与常规 9090/9097 HTTP 控制端口。")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }

                Divider()

                Toggle("自动发现本机 Clash / Mihomo 控制器（推荐，兼容 Clash Party / Verge / ClashX）", isOn: Binding(
                    get: { vm.config.clashAutoDiscover },
                    set: { v in vm.commitConfig { $0.clashAutoDiscover = v } }
                ))
                .toggleStyle(.switch)

                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                    GridRow {
                        Text("HTTP 控制地址")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                        TextField("http://127.0.0.1:9090", text: $vm.clashURLText)
                            .textFieldStyle(.roundedBorder)
                    }
                    GridRow {
                        Text("Unix Socket 路径")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                        TextField("留空自动发现（如 /tmp/mihomo-party-*.sock）", text: $vm.clashSocketText)
                            .textFieldStyle(.roundedBorder)
                    }
                    GridRow {
                        Text("API Secret (可选)")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                        SecureField("如配置了 external-controller secret 请填写", text: $vm.clashSecretText)
                            .textFieldStyle(.roundedBorder)
                    }
                    GridRow {
                        Text("Claude 策略组优先名")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                        TextField("Claude, AI, Anthropic, PROXY", text: $vm.groupNamesText)
                            .textFieldStyle(.roundedBorder)
                    }
                }

                HStack {
                    Button("保存并重新连接") {
                        let groups = vm.groupNamesText
                            .split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            .filter { !$0.isEmpty }
                        vm.commitConfig { cfg in
                            cfg.clashControllerURL = vm.clashURLText.trimmingCharacters(in: .whitespacesAndNewlines)
                            cfg.clashUnixSocketPath = vm.clashSocketText.trimmingCharacters(in: .whitespacesAndNewlines)
                            cfg.clashSecret = vm.clashSecretText
                            cfg.clashClaudeGroupNames = groups
                        }
                        vm.refreshNow()
                    }
                    .buttonStyle(.borderedProminent)
                    Spacer()
                }
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private var systemProxyCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("macOS 系统代理实时快照 (SCDynamicStore)", systemImage: "network")
                .font(.system(size: 14, weight: .bold))

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 16) {
                    infoBadge(title: "HTTP 代理", value: vm.snapshot.systemProxy.httpEnabled ? "\(vm.snapshot.systemProxy.httpHost ?? "-"):\(vm.snapshot.systemProxy.httpPort ?? 0)" : "关闭")
                    infoBadge(title: "HTTPS 代理", value: vm.snapshot.systemProxy.httpsEnabled ? "\(vm.snapshot.systemProxy.httpsHost ?? "-"):\(vm.snapshot.systemProxy.httpsPort ?? 0)" : "关闭")
                    infoBadge(title: "SOCKS 代理", value: vm.snapshot.systemProxy.socksEnabled ? "\(vm.snapshot.systemProxy.socksHost ?? "-"):\(vm.snapshot.systemProxy.socksPort ?? 0)" : "关闭")
                    infoBadge(title: "绕过检查", value: vm.snapshot.systemProxy.bypassesClaudeDomain ? "⚠️ 命中 Claude!" : "安全")
                }

                if !vm.snapshot.systemProxy.exceptionsList.isEmpty {
                    Text("代理忽略列表：\(vm.snapshot.systemProxy.exceptionsList.joined(separator: ", "))")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                }
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private var tunAndIPv6Card: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("TUN 虚拟网卡与物理网卡 IPv6 检测", systemImage: "cable.connector.horizontal")
                .font(.system(size: 14, weight: .bold))

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 16) {
                    infoBadge(title: "TUN 接管", value: vm.snapshot.tunStatus.isTunActive ? "已接管" : "未启用")
                    infoBadge(title: "默认路由接口", value: vm.snapshot.tunStatus.defaultRouteInterface ?? "-")
                    infoBadge(title: "活跃 utun", value: vm.snapshot.tunStatus.activeUtunInterfaces.isEmpty ? "无" : vm.snapshot.tunStatus.activeUtunInterfaces.joined(separator: ", "))
                    infoBadge(title: "Clash Fake-IP 路由", value: vm.snapshot.tunStatus.hasClashFakeIPRoute ? "存在 (198.18/15)" : "无")
                }

                if vm.snapshot.tunStatus.hasPublicIPv6OnPhysicalInterface {
                    Text("物理网卡检测到公网 IPv6：\(vm.snapshot.tunStatus.physicalIPv6Addresses.joined(separator: ", "))")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.orange)
                } else {
                    Text("物理网卡未分配公网 IPv6，无 IPv6 旁路泄露风险。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private var customProxyOverrideCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("自定义代理端口覆盖（高级）", systemImage: "gearshape.2")
                .font(.system(size: 14, weight: .bold))

            VStack(alignment: .leading, spacing: 10) {
                Toggle("手动指定探测代理端口（覆盖 macOS 系统代理设置）", isOn: Binding(
                    get: { vm.config.useCustomProxyOverride },
                    set: { v in vm.commitConfig { $0.useCustomProxyOverride = v } }
                ))
                .toggleStyle(.switch)

                if vm.config.useCustomProxyOverride {
                    HStack {
                        TextField("Host (如 127.0.0.1)", text: $vm.customHostText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 180)
                        TextField("Port (如 7890)", text: $vm.customPortText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 100)
                        Button("应用") {
                            if let p = Int(vm.customPortText), p > 0, p <= 65535 {
                                vm.commitConfig { cfg in
                                    cfg.customProxyHost = vm.customHostText.trimmingCharacters(in: .whitespacesAndNewlines)
                                    cfg.customProxyPort = p
                                }
                                vm.refreshNow()
                            }
                        }
                        .buttonStyle(.bordered)
                        Spacer()
                    }
                }
            }
            .padding(14)
            .background(cardBg)
        }
    }

    private func infoBadge(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .lineLimit(1)
                .truncationMode(.middle)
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
