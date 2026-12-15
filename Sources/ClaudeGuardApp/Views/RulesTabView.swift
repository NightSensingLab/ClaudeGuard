import SwiftUI
import ClaudeGuardCore

struct RulesTabView: View {
    @ObservedObject var vm: GuardViewModel

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                sectionCard(title: "1. 代理基础设施与路由风控", icon: "network.badge.shield.half.filled") {
                    ruleToggle(
                        title: "代理 / TUN 断开或端口失联立即熔断",
                        subtitle: "系统代理关闭、本地代理端口无响应或 TUN 接管失效时触发保护",
                        binding: boolBinding(\.checkProxyOffline)
                    )
                    Divider()
                    ruleToggle(
                        title: "系统代理关闭瞬间零延迟硬熔断 (SCDynamicStore)",
                        subtitle: "事件驱动捕获 macOS 系统代理开关关闭，不等下次轮询直接锁网",
                        binding: boolBinding(\.instantTripOnSystemProxyDisabled)
                    )
                    Divider()
                    ruleToggle(
                        title: "检测系统代理忽略列表 (ExceptionsList) 是否包含 Claude",
                        subtitle: "防止绕过列表误填 claude.ai 或 anthropic.com 导致流量直连",
                        binding: boolBinding(\.checkProxyBypassListForClaude)
                    )
                    Divider()
                    ruleToggle(
                        title: "TUN 虚拟网卡意外掉线熔断",
                        subtitle: "当此前由 Clash TUN 接管，突然回落至物理网卡 (en0/en1) 时触发",
                        binding: boolBinding(\.checkTunDropped)
                    )
                    Divider()
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("代理模式期望策略")
                                .font(.system(size: 13, weight: .medium))
                            Text("可设为自动识别系统代理/TUN，或严格锁定某一种模式")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("", selection: binding(\.proxyExpectationMode)) {
                            ForEach(ProxyExpectationMode.allCases) { mode in
                                Text(mode.title).tag(mode)
                            }
                        }
                        .frame(width: 280)
                    }
                }

                sectionCard(title: "2. 地域与出口 IP 风控（核心防封号）", icon: "globe.americas.fill") {
                    ruleToggle(
                        title: "高危封号国家/地区黑名单（0 延迟直熔）",
                        subtitle: "命中 CN / HK / MO / RU / IR 等 Anthropic 高危不支持区立刻断网",
                        binding: boolBinding(\.checkBlockedCountries)
                    )
                    Divider()
                    ruleToggle(
                        title: "严格安全国家/地区白名单校验",
                        subtitle: "出口地区只要不在允许白名单内即刻触发熔断保护",
                        binding: boolBinding(\.checkAllowedCountryWhitelist)
                    )

                    HStack(spacing: 10) {
                        Button {
                            vm.editingBlacklist = false
                            vm.countrySearchText = ""
                            vm.showCountryEditor = true
                        } label: {
                            Label("配置允许白名单 (\(vm.config.allowedCountries.count) 国)", systemImage: "checkmark.seal")
                        }
                        .buttonStyle(.bordered)

                        Button {
                            vm.editingBlacklist = true
                            vm.countrySearchText = ""
                            vm.showCountryEditor = true
                        } label: {
                            Label("配置高危黑名单 (\(vm.config.blockedCountries.count) 国)", systemImage: "nosign")
                        }
                        .buttonStyle(.bordered)
                        Spacer()
                    }
                    .padding(.vertical, 4)

                    Divider()
                    ruleToggle(
                        title: "出口国家跨区跳变立即熔断",
                        subtitle: "例如节点自动测速从意大利跳到日本或美国时立即阻断，防止频繁跨区引发风控",
                        binding: boolBinding(\.checkExitCountryChanged)
                    )
                    Divider()
                    ruleToggle(
                        title: "出口 IP 任意变动立即熔断（超严格）",
                        subtitle: "同国家内只要出口 IP 发生变化也触发保护（适合单固定住宅/VPS IP 用户）",
                        binding: boolBinding(\.checkExitIPChanged)
                    )
                    Divider()
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("锁定指定安全出口 IP")
                                .font(.system(size: 13, weight: .medium))
                            Text(vm.config.lockedExitIP.map { "当前已锁定：\($0)（任何偏离均触发零延迟熔断）" } ?? "当前未锁定特定 IP")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if vm.config.lockedExitIP != nil {
                            Button("解除锁定") { vm.clearLockedIP() }
                                .buttonStyle(.bordered)
                        }
                        Button("锁定当前 IP (\(vm.snapshot.effectiveExitIP ?? "-"))") {
                            vm.lockCurrentIP()
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(vm.snapshot.effectiveExitIP == nil)
                    }
                    Divider()
                    ruleToggle(
                        title: "WARP / 云厂商机房 IP 风险提示",
                        subtitle: "出口识别为 Cloudflare WARP 或常见高复用云机房 IP 时在面板显示温和提示（不强杀）",
                        binding: boolBinding(\.warnOnDatacenterOrWarpAnomaly)
                    )
                }

                sectionCard(title: "3. 隐蔽泄露与休眠瞬态防护", icon: "eye.slash.fill") {
                    ruleToggle(
                        title: "直连 IP 泄露比对（0 延迟直熔）",
                        subtitle: "将 claude.ai 实际出口 IP 与本机物理网卡直连 IP 比对，相同即实锤直连泄露",
                        binding: boolBinding(\.checkDirectIPLeak)
                    )
                    Divider()
                    ruleToggle(
                        title: "IPv6 绕过代理泄露检测",
                        subtitle: "监测物理网卡公网 IPv6 及 Claude 出口是否走本机 IPv6 绕过 IPv4 代理",
                        binding: boolBinding(\.checkIPv6Leak)
                    )
                    Divider()
                    ruleToggle(
                        title: "DNS 污染 / 异常解析检测",
                        subtitle: "检测 claude.ai 与 api.anthropic.com 本地解析是否落入非官方/非 Fake-IP 异常地址",
                        binding: boolBinding(\.checkDNSPollution)
                    )
                    Divider()
                    ruleToggle(
                        title: "Anthropic API 端点健康与 403/451 风控探测",
                        subtitle: "轻量探测 api.anthropic.com（无账号凭证），若返回 403/451 地区封锁立刻保护",
                        binding: boolBinding(\.checkAnthropicEndpointHealth)
                    )
                    Divider()
                    ruleToggle(
                        title: "代理在线但远程探测超时时也触发熔断（高延迟/SSH 隧道建议关闭）",
                        subtitle: "关闭时：只要本地代理端口与 Clash 分流正常，偶发远程超时仅黄灯提示，不强行冻结打断工作",
                        binding: boolBinding(\.tripOnProbeTimeout)
                    )
                    Divider()
                    ruleToggle(
                        title: "Mac 休眠唤醒瞬态保护窗（强烈推荐）",
                        subtitle: "合盖唤醒瞬间先临时锁定 Claude，等待代理恢复安全后再放行，杜绝唤醒 1~3 秒裸奔",
                        binding: boolBinding(\.enableWakeFromSleepGuard)
                    )
                    if vm.config.enableWakeFromSleepGuard {
                        HStack {
                            Text("唤醒保护窗时长：\(Int(vm.config.wakeGuardDurationSeconds)) 秒")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                            Slider(value: binding(\.wakeGuardDurationSeconds), in: 3...15, step: 1)
                                .frame(width: 220)
                            Spacer()
                        }
                    }
                }

                sectionCard(title: "4. Clash / Mihomo 深度联动风控", icon: "bolt.horizontal.circle.fill") {
                    ruleToggle(
                        title: "Clash 切换为 DIRECT 全局直连模式立即熔断",
                        subtitle: "通过 Mihomo / Clash 控制器 API 实时读取运行模式，切至 Direct 毫秒拦截",
                        binding: boolBinding(\.checkClashDirectMode)
                    )
                    Divider()
                    ruleToggle(
                        title: "Claude 活跃连接命中 DIRECT 分流策略立即熔断",
                        subtitle: "透视 Clash 活跃连接表，若 claude.ai / anthropic.com 走 DIRECT 立刻熔断",
                        binding: boolBinding(\.checkClashClaudeChainDirect)
                    )
                    Divider()
                    ruleToggle(
                        title: "节点名称命中高危地区关键词立即熔断",
                        subtitle: "监控 Claude 所用策略组及活跃连接节点名（英文 2 字母代码自动按词边界匹配，避免误杀）",
                        binding: boolBinding(\.checkClashBlockedNodeKeywords)
                    )
                    if vm.config.checkClashBlockedNodeKeywords {
                        HStack {
                            TextField("高危节点关键词（逗号分隔）", text: $vm.blockedKeywordsText)
                                .textFieldStyle(.roundedBorder)
                            Button("保存关键词") {
                                let list = vm.blockedKeywordsText
                                    .split(separator: ",")
                                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                    .filter { !$0.isEmpty }
                                vm.commitConfig { $0.blockedNodeKeywords = list }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }

                sectionCard(title: "5. 断网保护执行动作与恢复策略", icon: "lock.shield.fill") {
                    ruleToggle(
                        title: "启用 macOS 内核 pf 防火墙阻断 + 强制掐断现存连接 (pfctl -k)",
                        subtitle: "精准阻断 Anthropic 专属网段 (160.79.104.0/23, 2607:6bc0::/48) 与实时解析 IP，不影响其他软件上网",
                        binding: boolBinding(\.enablePFFirewallBlock)
                    )
                    Divider()
                    ruleToggle(
                        title: "叠加 /etc/hosts 域名黑洞兜底 + 刷新 DNS 缓存",
                        subtitle: "保护期间将 Claude 全系域名指向 0.0.0.0 与 ::，解除保护时自动恢复原状",
                        binding: boolBinding(\.enableHostsBlackhole)
                    )
                    Divider()
                    ruleToggle(
                        title: "联动 Clash API 断开 Claude 活跃代理连接",
                        subtitle: "通过 DELETE /connections/{id} 瞬间掐断已通过代理建立的 Claude 长连接",
                        binding: boolBinding(\.enableClashConnectionKill)
                    )
                    Divider()
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Claude Desktop 进程联动保护方式")
                            .font(.system(size: 13, weight: .semibold))
                        Picker("", selection: binding(\.claudeProcessAction)) {
                            ForEach(ClaudeProcessAction.allCases) { action in
                                Text(action.title).tag(action)
                            }
                        }
                        .pickerStyle(.radioGroup)
                        Text(vm.config.claudeProcessAction.detailDescription)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                    Divider()
                    ruleToggle(
                        title: "保护期间阻止 Claude Desktop 误启动",
                        subtitle: "熔断保护生效期间若手动误点了 Claude 图标，将自动冻结或退出防止裸奔",
                        binding: boolBinding(\.blockClaudeRelaunchWhileProtected)
                    )
                    Divider()
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("熔断后恢复策略")
                                .font(.system(size: 13, weight: .medium))
                            Text("推荐「定时复检自动解除」：仅在触发自动熔断后按周期复检，正常则自动解除熔断；正常态下不运行该任务")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("", selection: binding(\.recoveryPolicy)) {
                            ForEach(RecoveryPolicy.allCases) { p in
                                Text(p.title).tag(p)
                            }
                        }
                        .frame(width: 290)
                    }
                    if vm.config.recoveryPolicy == .autoCheckEveryInterval {
                        HStack {
                            Text("熔断后自动复检周期：每 \(Int(vm.config.protectedRecheckIntervalMinutes)) 分钟一次（正常即自动解除）")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(.blue)
                            Slider(value: binding(\.protectedRecheckIntervalMinutes), in: 1...30, step: 1)
                                .frame(width: 210)
                            Spacer()
                        }
                    }
                    Divider()
                    HStack(spacing: 20) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("正常态守护频率：每 \(Int(vm.config.pollIntervalSeconds)) 秒")
                                .font(.system(size: 12, weight: .medium))
                            Slider(value: binding(\.pollIntervalSeconds), in: 3...60, step: 1)
                                .frame(width: 190)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text("单次探测超时：\(Int(vm.config.probeTimeoutSeconds)) 秒")
                                .font(.system(size: 12, weight: .medium))
                            Slider(value: binding(\.probeTimeoutSeconds), in: 4...20, step: 1)
                                .frame(width: 170)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text("网络抖动容错：连续 \(vm.config.softFailureThreshold) 次")
                                .font(.system(size: 12, weight: .medium))
                            Slider(
                                value: Binding(
                                    get: { Double(vm.config.softFailureThreshold) },
                                    set: { val in vm.commitConfig { $0.softFailureThreshold = Int(val.rounded()) } }
                                ),
                                in: 1...5,
                                step: 1
                            )
                            .frame(width: 170)
                        }
                        Spacer()
                    }
                    Text("注：高危泄露（代理关闭、高危地区、直连泄露、Clash Direct）始终为 0 延迟首次即熔断；抖动容错仅用于普通超时探测防误杀。")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    Divider()
                    HStack(spacing: 24) {
                        Toggle("顶置紧急弹窗警报", isOn: boolBinding(\.showFloatingEmergencyAlert))
                        Toggle("macOS 系统通知", isOn: boolBinding(\.sendSystemNotification))
                        Toggle("播放警报提示音", isOn: boolBinding(\.playAlertSound))
                        Toggle("菜单栏显示延迟", isOn: boolBinding(\.showLatencyInMenuBar))
                    }
                    .font(.system(size: 12))
                }
            }
            .padding(20)
        }
        .onAppear {
            vm.blockedKeywordsText = vm.config.blockedNodeKeywords.joined(separator: ", ")
        }
        .sheet(isPresented: $vm.showCountryEditor) {
            CountryListPickerSheet(vm: vm, editingBlacklist: vm.editingBlacklist)
        }
    }

    private func sectionCard<Content: View>(title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon)
                .font(.system(size: 14, weight: .bold))
            VStack(alignment: .leading, spacing: 10) {
                content()
            }
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Color.primary.opacity(0.08)))
            )
        }
    }

    private func ruleToggle(title: String, subtitle: String, binding: Binding<Bool>) -> some View {
        Toggle(isOn: binding) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                Text(subtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
        }
        .toggleStyle(.switch)
    }

    private func boolBinding(_ keyPath: WritableKeyPath<ProtectionConfig, Bool>) -> Binding<Bool> {
        Binding(
            get: { vm.config[keyPath: keyPath] },
            set: { newVal in vm.commitConfig { $0[keyPath: keyPath] = newVal } }
        )
    }

    private func binding<T>(_ keyPath: WritableKeyPath<ProtectionConfig, T>) -> Binding<T> {
        Binding(
            get: { vm.config[keyPath: keyPath] },
            set: { newVal in vm.commitConfig { $0[keyPath: keyPath] = newVal } }
        )
    }
}

struct CountryListPickerSheet: View {
    @ObservedObject var vm: GuardViewModel
    let editingBlacklist: Bool
    @Environment(\.dismiss) private var dismiss

    private var filtered: [CountryInfo] {
        let q = vm.countrySearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if q.isEmpty { return CountryCatalog.all }
        return CountryCatalog.all.filter {
            $0.chineseName.localizedCaseInsensitiveContains(q) ||
            $0.englishName.localizedCaseInsensitiveContains(q) ||
            $0.code.localizedCaseInsensitiveContains(q)
        }
    }

    var body: some View {
        VStack(spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(editingBlacklist ? "高危封号国家/地区黑名单" : "安全国家/地区允许白名单")
                        .font(.system(size: 16, weight: .bold))
                    Text(editingBlacklist ? "出口命中下列任一国家将立刻触发 0 延迟熔断" : "仅允许下列国家/地区作为 Claude 安全出口")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("恢复默认") {
                    vm.commitConfig { cfg in
                        if editingBlacklist {
                            cfg.blockedCountries = CountryCatalog.defaultBlockedCountries
                        } else {
                            cfg.allowedCountries = CountryCatalog.defaultAllowedCountries
                        }
                    }
                }
                .buttonStyle(.bordered)
                Button("完成") { dismiss() }
                    .buttonStyle(.borderedProminent)
            }

            TextField("搜索国家名称或代码（如 US / 日本 / HK）", text: $vm.countrySearchText)
                .textFieldStyle(.roundedBorder)

            ScrollView {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 155), spacing: 8)], spacing: 8) {
                    ForEach(filtered) { item in
                        let isSelected = editingBlacklist
                            ? vm.config.blockedCountries.contains(item.code)
                            : vm.config.allowedCountries.contains(item.code)

                        Button {
                            vm.commitConfig { cfg in
                                if editingBlacklist {
                                    if cfg.blockedCountries.contains(item.code) {
                                        cfg.blockedCountries.remove(item.code)
                                    } else {
                                        cfg.blockedCountries.insert(item.code)
                                    }
                                } else {
                                    if cfg.allowedCountries.contains(item.code) {
                                        cfg.allowedCountries.remove(item.code)
                                    } else {
                                        cfg.allowedCountries.insert(item.code)
                                    }
                                }
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Text(item.flag)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.chineseName)
                                        .font(.system(size: 12, weight: .semibold))
                                    Text(item.code)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: isSelected ? (editingBlacklist ? "xmark.circle.fill" : "checkmark.circle.fill") : "circle")
                                    .foregroundStyle(isSelected ? (editingBlacklist ? .red : .green) : .secondary)
                            }
                            .padding(8)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(isSelected ? (editingBlacklist ? Color.red.opacity(0.12) : Color.green.opacity(0.12)) : Color.primary.opacity(0.04))
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .padding(16)
        .frame(width: 580, height: 480)
    }
}
