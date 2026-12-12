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
    case manualConfirm = "manual"
    case autoAfterHealthyStreak = "auto"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .manualConfirm: return "安全后需手动确认解除 (推荐)"
        case .autoAfterHealthyStreak: return "连续安全检测通过后自动解除"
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
    public var pollIntervalSeconds: Double = 4.0
    public var probeTimeoutSeconds: Double = 4.5
    public var softFailureThreshold: Int = 2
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
    public var recoveryPolicy: RecoveryPolicy = .manualConfirm
    public var showFloatingEmergencyAlert: Bool = true
    public var sendSystemNotification: Bool = true
    public var playAlertSound: Bool = true
    public var showLatencyInMenuBar: Bool = true

    // MARK: - Protected Anthropic / Claude domains & official CIDRs
    public var protectedDomains: [String] = ProtectionConfig.defaultProtectedDomains
    public var protectedCIDRs: [String] = ProtectionConfig.defaultProtectedCIDRs

    public init() {}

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
