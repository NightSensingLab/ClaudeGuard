import Foundation

public enum ClaudeProcessAction: String, Codable, CaseIterable, Sendable, Identifiable {
    case freeze = "freeze"
    case terminate = "terminate"
    case none = "none"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .freeze: return "冻结 Claude 进程 (SIGSTOP · 保留窗口)"
        case .terminate: return "立即关闭 Claude 进程 (最彻底)"
        case .none: return "仅网络层阻断 (不干预进程)"
        }
    }

    public var shortTitle: String {
        switch self {
        case .freeze: return "冻结进程"
        case .terminate: return "关闭进程"
        case .none: return "不干预"
        }
    }

    public var detailDescription: String {
        switch self {
        case .freeze:
            return "瞬时暂停 Claude Desktop 及全部 Helper/网络子进程，连高危代理节点的流量也一并截断；恢复安全后一键解冻，对话界面不丢失。"
        case .terminate:
            return "触发保护时强制退出 Claude Desktop，并在保护期间拦截误启动；安全恢复后可一键重新打开。"
        case .none:
            return "仅通过 pf 防火墙、hosts 屏蔽和 Clash 断链保护网络，不暂停也不退出 Claude 进程。"
        }
    }
}

public enum RecoveryPolicy: String, Codable, CaseIterable, Sendable, Identifiable {
    case autoCheckEveryInterval = "auto_interval"
    case manualConfirm = "manual"
    case autoAfterHealthyStreak = "auto"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .autoCheckEveryInterval: return "熔断后定时复检，正常即自动解除 (推荐 · 默认5分钟)"
        case .manualConfirm: return "安全后需手动确认解除"
        case .autoAfterHealthyStreak: return "高频复检连续通过后自动解除"
        }
    }
}

public enum ProxyExpectationMode: String, Codable, CaseIterable, Sendable, Identifiable {
    case auto = "auto"
    case systemProxyOnly = "systemProxyOnly"
    case tunOnly = "tunOnly"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .auto: return "自动识别 (系统代理或 Clash TUN 任一在线)"
        case .systemProxyOnly: return "严格要求系统代理在线"
        case .tunOnly: return "严格要求 TUN 虚拟网卡在线"
        }
    }
}

public struct ProtectionConfig: Codable, Equatable, Sendable {
    // MARK: - Monitoring cadence & tolerance
    public var monitoringEnabled: Bool = true
    public var pollIntervalSeconds: Double = 10.0
    public var probeTimeoutSeconds: Double = 10.0
    public var softFailureThreshold: Int = 3
    public var autoRecoveryHealthyStreak: Int = 3

    // MARK: - Proxy expectation
    public var proxyExpectationMode: ProxyExpectationMode = .auto
    public var customProxyHost: String = "127.0.0.1"
    public var customProxyPort: Int = 7890
    public var useCustomProxyOverride: Bool = false

    // MARK: - Risk detection rules (all user toggleable!)
    public var checkProxyOffline: Bool = true
    public var instantTripOnSystemProxyDisabled: Bool = true
    public var checkProxyBypassListForClaude: Bool = true
    public var checkTunDropped: Bool = true
    public var checkBlockedCountries: Bool = true
    public var checkAllowedCountryWhitelist: Bool = true
    public var checkDirectIPLeak: Bool = true
    public var checkExitIPChanged: Bool = false
    public var checkExitCountryChanged: Bool = true
    public var checkIPv6Leak: Bool = true
    public var checkDNSPollution: Bool = true
    public var checkAnthropicEndpointHealth: Bool = true
    public var tripOnProbeTimeout: Bool = false
    public var checkClashDirectMode: Bool = true
    public var checkClashClaudeChainDirect: Bool = true
    public var checkClashBlockedNodeKeywords: Bool = true
    public var warnOnDatacenterOrWarpAnomaly: Bool = true
    public var enableWakeFromSleepGuard: Bool = true
    public var wakeGuardDurationSeconds: Double = 6.0

    // MARK: - Geo & lock lists
    public var allowedCountries: Set<String> = CountryCatalog.defaultAllowedCountries
    public var blockedCountries: Set<String> = CountryCatalog.defaultBlockedCountries
    public var lockedExitIP: String? = nil
    public var lockedExitCountry: String? = nil
    public var blockedNodeKeywords: [String] = ["香港", "HK", "Hong Kong", "HongKong", "中国", "CN", "Russia", "俄罗斯", "澳门", "MO"]

    // MARK: - Clash / Mihomo controller integration
    public var clashAutoDiscover: Bool = true
    public var clashControllerURL: String = "http://127.0.0.1:9090"
    public var clashUnixSocketPath: String = ""
    public var clashSecret: String = ""
    public var clashClaudeGroupNames: [String] = ["Claude", "AI", "Anthropic", "OpenAI", "PROXY", "Proxy", "节点选择"]

    // MARK: - Kill switch actions
    public var enablePFFirewallBlock: Bool = true
    public var enableHostsBlackhole: Bool = true
    public var enableClashConnectionKill: Bool = true
    public var claudeProcessAction: ClaudeProcessAction = .freeze
    public var blockClaudeRelaunchWhileProtected: Bool = true

    // MARK: - Alerts & Recovery
    public var recoveryPolicy: RecoveryPolicy = .autoCheckEveryInterval
    public var protectedRecheckIntervalMinutes: Double = 5.0
    public var showFloatingEmergencyAlert: Bool = true
    public var sendSystemNotification: Bool = true
    public var playAlertSound: Bool = true
    public var showLatencyInMenuBar: Bool = true

    // MARK: - Protected Anthropic / Claude domains & official CIDRs
    public var protectedDomains: [String] = ProtectionConfig.defaultProtectedDomains
    public var protectedCIDRs: [String] = ProtectionConfig.defaultProtectedCIDRs

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = ProtectionConfig()
        monitoringEnabled = try c.decodeIfPresent(Bool.self, forKey: .monitoringEnabled) ?? d.monitoringEnabled
        pollIntervalSeconds = try c.decodeIfPresent(Double.self, forKey: .pollIntervalSeconds) ?? d.pollIntervalSeconds
        probeTimeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .probeTimeoutSeconds) ?? d.probeTimeoutSeconds
        softFailureThreshold = try c.decodeIfPresent(Int.self, forKey: .softFailureThreshold) ?? d.softFailureThreshold
        autoRecoveryHealthyStreak = try c.decodeIfPresent(Int.self, forKey: .autoRecoveryHealthyStreak) ?? d.autoRecoveryHealthyStreak
        proxyExpectationMode = try c.decodeIfPresent(ProxyExpectationMode.self, forKey: .proxyExpectationMode) ?? d.proxyExpectationMode
        customProxyHost = try c.decodeIfPresent(String.self, forKey: .customProxyHost) ?? d.customProxyHost
        customProxyPort = try c.decodeIfPresent(Int.self, forKey: .customProxyPort) ?? d.customProxyPort
        useCustomProxyOverride = try c.decodeIfPresent(Bool.self, forKey: .useCustomProxyOverride) ?? d.useCustomProxyOverride
        checkProxyOffline = try c.decodeIfPresent(Bool.self, forKey: .checkProxyOffline) ?? d.checkProxyOffline
        instantTripOnSystemProxyDisabled = try c.decodeIfPresent(Bool.self, forKey: .instantTripOnSystemProxyDisabled) ?? d.instantTripOnSystemProxyDisabled
        checkProxyBypassListForClaude = try c.decodeIfPresent(Bool.self, forKey: .checkProxyBypassListForClaude) ?? d.checkProxyBypassListForClaude
        checkTunDropped = try c.decodeIfPresent(Bool.self, forKey: .checkTunDropped) ?? d.checkTunDropped
        checkBlockedCountries = try c.decodeIfPresent(Bool.self, forKey: .checkBlockedCountries) ?? d.checkBlockedCountries
        checkAllowedCountryWhitelist = try c.decodeIfPresent(Bool.self, forKey: .checkAllowedCountryWhitelist) ?? d.checkAllowedCountryWhitelist
        checkDirectIPLeak = try c.decodeIfPresent(Bool.self, forKey: .checkDirectIPLeak) ?? d.checkDirectIPLeak
        checkExitIPChanged = try c.decodeIfPresent(Bool.self, forKey: .checkExitIPChanged) ?? d.checkExitIPChanged
        checkExitCountryChanged = try c.decodeIfPresent(Bool.self, forKey: .checkExitCountryChanged) ?? d.checkExitCountryChanged
        checkIPv6Leak = try c.decodeIfPresent(Bool.self, forKey: .checkIPv6Leak) ?? d.checkIPv6Leak
        checkDNSPollution = try c.decodeIfPresent(Bool.self, forKey: .checkDNSPollution) ?? d.checkDNSPollution
        checkAnthropicEndpointHealth = try c.decodeIfPresent(Bool.self, forKey: .checkAnthropicEndpointHealth) ?? d.checkAnthropicEndpointHealth
        tripOnProbeTimeout = try c.decodeIfPresent(Bool.self, forKey: .tripOnProbeTimeout) ?? d.tripOnProbeTimeout
        checkClashDirectMode = try c.decodeIfPresent(Bool.self, forKey: .checkClashDirectMode) ?? d.checkClashDirectMode
        checkClashClaudeChainDirect = try c.decodeIfPresent(Bool.self, forKey: .checkClashClaudeChainDirect) ?? d.checkClashClaudeChainDirect
        checkClashBlockedNodeKeywords = try c.decodeIfPresent(Bool.self, forKey: .checkClashBlockedNodeKeywords) ?? d.checkClashBlockedNodeKeywords
        warnOnDatacenterOrWarpAnomaly = try c.decodeIfPresent(Bool.self, forKey: .warnOnDatacenterOrWarpAnomaly) ?? d.warnOnDatacenterOrWarpAnomaly
        enableWakeFromSleepGuard = try c.decodeIfPresent(Bool.self, forKey: .enableWakeFromSleepGuard) ?? d.enableWakeFromSleepGuard
        wakeGuardDurationSeconds = try c.decodeIfPresent(Double.self, forKey: .wakeGuardDurationSeconds) ?? d.wakeGuardDurationSeconds
        allowedCountries = try c.decodeIfPresent(Set<String>.self, forKey: .allowedCountries) ?? d.allowedCountries
        blockedCountries = try c.decodeIfPresent(Set<String>.self, forKey: .blockedCountries) ?? d.blockedCountries
        lockedExitIP = try c.decodeIfPresent(String.self, forKey: .lockedExitIP) ?? d.lockedExitIP
        lockedExitCountry = try c.decodeIfPresent(String.self, forKey: .lockedExitCountry) ?? d.lockedExitCountry
        blockedNodeKeywords = try c.decodeIfPresent([String].self, forKey: .blockedNodeKeywords) ?? d.blockedNodeKeywords
        clashAutoDiscover = try c.decodeIfPresent(Bool.self, forKey: .clashAutoDiscover) ?? d.clashAutoDiscover
        clashControllerURL = try c.decodeIfPresent(String.self, forKey: .clashControllerURL) ?? d.clashControllerURL
        clashUnixSocketPath = try c.decodeIfPresent(String.self, forKey: .clashUnixSocketPath) ?? d.clashUnixSocketPath
        clashSecret = try c.decodeIfPresent(String.self, forKey: .clashSecret) ?? d.clashSecret
        clashClaudeGroupNames = try c.decodeIfPresent([String].self, forKey: .clashClaudeGroupNames) ?? d.clashClaudeGroupNames
        enablePFFirewallBlock = try c.decodeIfPresent(Bool.self, forKey: .enablePFFirewallBlock) ?? d.enablePFFirewallBlock
        enableHostsBlackhole = try c.decodeIfPresent(Bool.self, forKey: .enableHostsBlackhole) ?? d.enableHostsBlackhole
        enableClashConnectionKill = try c.decodeIfPresent(Bool.self, forKey: .enableClashConnectionKill) ?? d.enableClashConnectionKill
        claudeProcessAction = try c.decodeIfPresent(ClaudeProcessAction.self, forKey: .claudeProcessAction) ?? d.claudeProcessAction
        blockClaudeRelaunchWhileProtected = try c.decodeIfPresent(Bool.self, forKey: .blockClaudeRelaunchWhileProtected) ?? d.blockClaudeRelaunchWhileProtected
        recoveryPolicy = try c.decodeIfPresent(RecoveryPolicy.self, forKey: .recoveryPolicy) ?? d.recoveryPolicy
        protectedRecheckIntervalMinutes = try c.decodeIfPresent(Double.self, forKey: .protectedRecheckIntervalMinutes) ?? d.protectedRecheckIntervalMinutes
        showFloatingEmergencyAlert = try c.decodeIfPresent(Bool.self, forKey: .showFloatingEmergencyAlert) ?? d.showFloatingEmergencyAlert
        sendSystemNotification = try c.decodeIfPresent(Bool.self, forKey: .sendSystemNotification) ?? d.sendSystemNotification
        playAlertSound = try c.decodeIfPresent(Bool.self, forKey: .playAlertSound) ?? d.playAlertSound
        showLatencyInMenuBar = try c.decodeIfPresent(Bool.self, forKey: .showLatencyInMenuBar) ?? d.showLatencyInMenuBar
        protectedDomains = try c.decodeIfPresent([String].self, forKey: .protectedDomains) ?? d.protectedDomains
        protectedCIDRs = try c.decodeIfPresent([String].self, forKey: .protectedCIDRs) ?? d.protectedCIDRs
    }

    public static let defaultProtectedDomains: [String] = [
        "claude.ai",
        "www.claude.ai",
        "api.anthropic.com",
        "console.anthropic.com",
        "anthropic.com",
        "www.anthropic.com",
        "claude.com",
        "www.claude.com",
        "a-api.anthropic.com",
        "s-api.anthropic.com",
        "statsig.anthropic.com",
        "mcp-proxy.anthropic.com",
        "bridge.claudeusercontent.com",
        "claudeusercontent.com",
        "downloads.claude.ai"
    ]

    public static let defaultProtectedCIDRs: [String] = [
        "160.79.104.0/23",
        "2607:6bc0::/48"
    ]

    public static var configFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport
            .appendingPathComponent("ClaudeGuard", isDirectory: true)
            .appendingPathComponent("config.json")
    }

    public static func load(from url: URL = configFileURL) -> ProtectionConfig {
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(ProtectionConfig.self, from: data) else {
            return ProtectionConfig()
        }
        return decoded
    }

    public func save(to url: URL = configFileURL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        try data.write(to: url, options: .atomic)
    }
}
