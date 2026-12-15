import Foundation

public enum RiskSeverity: String, Codable, Comparable, Sendable {
    case info
    case warning
    case softTrip      // Trips after consecutive failure threshold (prevents transient jitter false kills)
    case criticalTrip  // Trips IMMEDIATELY on first detection (0-latency leak/high-risk protection)

    private var rank: Int {
        switch self {
        case .info: return 0
        case .warning: return 1
        case .softTrip: return 2
        case .criticalTrip: return 3
        }
    }

    public static func < (lhs: RiskSeverity, rhs: RiskSeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum RiskCategory: String, Codable, Sendable {
    case proxyOffline = "proxy_offline"
    case proxyBypassList = "proxy_bypass_list"
    case tunDropped = "tun_dropped"
    case clashDirectMode = "clash_direct_mode"
    case clashChainDirect = "clash_chain_direct"
    case clashBlockedNode = "clash_blocked_node"
    case blockedCountry = "blocked_country"
    case nonWhitelistedCountry = "non_whitelisted_country"
    case directIPLeak = "direct_ip_leak"
    case exitIPChanged = "exit_ip_changed"
    case exitCountryChanged = "exit_country_changed"
    case ipv6Leak = "ipv6_leak"
    case dnsPollution = "dns_pollution"
    case claudeUnreachable = "claude_unreachable"
    case anthropicGeoBlocked = "anthropic_geo_blocked"
    case warpOrDatacenterWarning = "warp_datacenter_warning"
}

public struct RiskFinding: Identifiable, Equatable, Sendable {
    public let id: String
    public let category: RiskCategory
    public let severity: RiskSeverity
    public let title: String
    public let detail: String

    public init(category: RiskCategory, severity: RiskSeverity, title: String, detail: String) {
        self.id = "\(category.rawValue)-\(severity.rawValue)"
        self.category = category
        self.severity = severity
        self.title = title
        self.detail = detail
    }
}

public struct RiskAssessment: Equatable, Sendable {
    public let timestamp: Date
    public let findings: [RiskFinding]
    public let highestSeverity: RiskSeverity
    public let isHealthy: Bool
    public let summary: String

    public init(timestamp: Date = Date(), findings: [RiskFinding]) {
        self.timestamp = timestamp
        self.findings = findings
        self.highestSeverity = findings.map(\.severity).max() ?? .info
        self.isHealthy = !findings.contains { $0.severity >= .softTrip }
        if let top = findings.sorted(by: { $0.severity > $1.severity }).first {
            self.summary = top.title
        } else {
            self.summary = "Claude 网络路径安全"
        }
    }

    public var hasCriticalTrip: Bool {
        findings.contains { $0.severity == .criticalTrip }
    }

    public var hasSoftTrip: Bool {
        findings.contains { $0.severity == .softTrip }
    }

    public var tripFindings: [RiskFinding] {
        findings.filter { $0.severity >= .softTrip }
    }
}

public enum ProtectionState: Equatable, Sendable {
    case initializing
    case safe
    case warning(reason: String, consecutiveFailures: Int, threshold: Int)
    case wakeGuard(remainingSeconds: Int)
    case protected(reason: String, triggeredAt: Date, isManual: Bool, networkRecoveredNow: Bool, nextRecheckAt: Date?)
    case paused

    public var isProtected: Bool {
        if case .protected = self { return true }
        if case .wakeGuard = self { return true }
        return false
    }

    public var nextRecheckDate: Date? {
        if case .protected(_, _, _, _, let next) = self { return next }
        return nil
    }

    public var statusTitle: String {
        switch self {
        case .initializing: return "正在初始化检测..."
        case .safe: return "代理安全 · 实时守护中"
        case .warning(let reason, let count, let threshold):
            return "网络波动 (\(count)/\(threshold)) · \(reason)"
        case .wakeGuard(let sec):
            return "唤醒保护锁 (\(sec)s) · 等待代理就绪"
        case .protected(_, _, let isManual, let recovered, let nextRecheck):
            if isManual {
                return recovered ? "已手动熔断保护 · 当前代理已可用" : "已手动熔断保护"
            }
            if recovered {
                return "已自动熔断 · 代理已恢复，待确认解除"
            }
            if nextRecheck != nil {
                return "已触发断网保护 · 定时自动复检中"
            }
            return "已触发断网保护！"
        case .paused:
            return "监控已暂停"
        }
    }
}

public enum AuditLevel: String, Codable, CaseIterable, Sendable {
    case info = "INFO"
    case success = "SAFE"
    case warning = "WARN"
    case critical = "PROTECT"
}

public struct AuditEvent: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: AuditLevel
    public let title: String
    public let detail: String
    public let exitIP: String?
    public let countryCode: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        level: AuditLevel,
        title: String,
        detail: String,
        exitIP: String? = nil,
        countryCode: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.title = title
        self.detail = detail
        self.exitIP = exitIP
        self.countryCode = countryCode
    }
}
