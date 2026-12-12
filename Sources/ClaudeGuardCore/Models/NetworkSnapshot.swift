import Foundation

public struct SystemProxyStatus: Equatable, Sendable {
    public var httpEnabled: Bool = false
    public var httpHost: String?
    public var httpPort: Int?
    public var httpsEnabled: Bool = false
    public var httpsHost: String?
    public var httpsPort: Int?
    public var socksEnabled: Bool = false
    public var socksHost: String?
    public var socksPort: Int?
    public var pacEnabled: Bool = false
    public var pacURL: String?
    public var exceptionsList: [String] = []

    public init(
        httpEnabled: Bool = false,
        httpHost: String? = nil,
        httpPort: Int? = nil,
        httpsEnabled: Bool = false,
        httpsHost: String? = nil,
        httpsPort: Int? = nil,
        socksEnabled: Bool = false,
        socksHost: String? = nil,
        socksPort: Int? = nil,
        pacEnabled: Bool = false,
        pacURL: String? = nil,
        exceptionsList: [String] = []
    ) {
        self.httpEnabled = httpEnabled
        self.httpHost = httpHost
        self.httpPort = httpPort
        self.httpsEnabled = httpsEnabled
        self.httpsHost = httpsHost
        self.httpsPort = httpsPort
        self.socksEnabled = socksEnabled
        self.socksHost = socksHost
        self.socksPort = socksPort
        self.pacEnabled = pacEnabled
        self.pacURL = pacURL
        self.exceptionsList = exceptionsList
    }

    public var isAnyEnabled: Bool {
        (httpsEnabled && httpsHost != nil && (httpsPort ?? 0) > 0) ||
        (httpEnabled && httpHost != nil && (httpPort ?? 0) > 0) ||
        (socksEnabled && socksHost != nil && (socksPort ?? 0) > 0) ||
        pacEnabled
    }

    public var primaryEndpoint: (scheme: String, host: String, port: Int)? {
        if httpsEnabled, let h = httpsHost, let p = httpsPort, p > 0 {
            return ("http", h, p)
        }
        if httpEnabled, let h = httpHost, let p = httpPort, p > 0 {
            return ("http", h, p)
        }
        if socksEnabled, let h = socksHost, let p = socksPort, p > 0 {
            return ("socks5", h, p)
        }
        return nil
    }

    public var bypassesClaudeDomain: Bool {
        let targets = ["claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com"]
        return exceptionsList.contains { raw in
            let pattern = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return targets.contains { domain in
                pattern == domain || pattern == "*.\(domain)" || pattern.contains("claude") || pattern.contains("anthropic")
            }
        }
    }

    public var summaryText: String {
        if let ep = primaryEndpoint {
            return "\(ep.scheme.uppercased()) \(ep.host):\(ep.port)"
        }
        if pacEnabled {
            return "PAC 自动代理"
        }
        return "未开启"
    }
}

public struct TunInterfaceStatus: Equatable, Sendable {
    public var activeUtunInterfaces: [String] = []
    public var defaultRouteInterface: String?
    public var hasSplitDefaultRoute: Bool = false
    public var hasClashFakeIPRoute: Bool = false
    public var clashTunReportedEnabled: Bool = false
    public var hasPublicIPv6OnPhysicalInterface: Bool = false
    public var physicalIPv6Addresses: [String] = []

    public init(
        activeUtunInterfaces: [String] = [],
        defaultRouteInterface: String? = nil,
        hasSplitDefaultRoute: Bool = false,
        hasClashFakeIPRoute: Bool = false,
        clashTunReportedEnabled: Bool = false,
        hasPublicIPv6OnPhysicalInterface: Bool = false,
        physicalIPv6Addresses: [String] = []
    ) {
        self.activeUtunInterfaces = activeUtunInterfaces
        self.defaultRouteInterface = defaultRouteInterface
        self.hasSplitDefaultRoute = hasSplitDefaultRoute
        self.hasClashFakeIPRoute = hasClashFakeIPRoute
        self.clashTunReportedEnabled = clashTunReportedEnabled
        self.hasPublicIPv6OnPhysicalInterface = hasPublicIPv6OnPhysicalInterface
        self.physicalIPv6Addresses = physicalIPv6Addresses
    }

    public var isTunActive: Bool {
        if clashTunReportedEnabled { return true }
        if let def = defaultRouteInterface, def.hasPrefix("utun") { return true }
        if hasSplitDefaultRoute || hasClashFakeIPRoute { return true }
        return false
    }

    public var summaryText: String {
        if isTunActive {
            let iface = defaultRouteInterface?.hasPrefix("utun") == true
                ? defaultRouteInterface!
                : (activeUtunInterfaces.first ?? "utun")
            return "TUN 在线 (\(iface))"
        }
        return "未启用 TUN"
    }
}

public struct ClashClaudeConnection: Identifiable, Equatable, Sendable {
    public let id: String
    public let host: String
    public let chains: [String]
    public let rule: String
    public let rulePayload: String
    public let network: String

    public init(id: String, host: String, chains: [String], rule: String, rulePayload: String = "", network: String = "tcp") {
        self.id = id
        self.host = host
        self.chains = chains
        self.rule = rule
        self.rulePayload = rulePayload
        self.network = network
    }

    public var isDirect: Bool {
        chains.contains { $0.uppercased() == "DIRECT" }
    }

    public var displayChain: String {
        chains.reversed().joined(separator: " → ")
    }
}

public struct ClashControllerStatus: Equatable, Sendable {
    public var isConnected: Bool = false
    public var endpointDescription: String = "未连接"
    public var mode: String? // rule / global / direct
    public var tunEnabled: Bool = false
    public var tunDevice: String?
    public var mixedPort: Int?
    public var activeClaudeGroup: String?
    public var activeClaudeNode: String?
    public var activeClaudeConnections: [ClashClaudeConnection] = []
    public var totalActiveConnections: Int = 0
    public var errorMessage: String?

    public init(
        isConnected: Bool = false,
        endpointDescription: String = "未连接",
        mode: String? = nil,
        tunEnabled: Bool = false,
        tunDevice: String? = nil,
        mixedPort: Int? = nil,
        activeClaudeGroup: String? = nil,
        activeClaudeNode: String? = nil,
        activeClaudeConnections: [ClashClaudeConnection] = [],
        totalActiveConnections: Int = 0,
        errorMessage: String? = nil
    ) {
        self.isConnected = isConnected
        self.endpointDescription = endpointDescription
        self.mode = mode
        self.tunEnabled = tunEnabled
        self.tunDevice = tunDevice
        self.mixedPort = mixedPort
        self.activeClaudeGroup = activeClaudeGroup
        self.activeClaudeNode = activeClaudeNode
        self.activeClaudeConnections = activeClaudeConnections
        self.totalActiveConnections = totalActiveConnections
        self.errorMessage = errorMessage
    }

    public var effectiveNodeName: String? {
        if let connNode = activeClaudeConnections.first?.chains.first, !connNode.isEmpty {
            return connNode
        }
        return activeClaudeNode
    }
}

public struct ClaudeTraceResult: Equatable, Sendable {
    public var reachable: Bool = false
    public var exitIP: String?
    public var countryCode: String?
    public var colo: String?
    public var tlsVersion: String?
    public var warpStatus: String?
    public var latencyMs: Int?
    public var sourceEndpoint: String = "claude.ai/cdn-cgi/trace"
    public var isIPv6Exit: Bool {
        exitIP?.contains(":") == true
    }
    public var errorMessage: String?

    public init(
        reachable: Bool = false,
        exitIP: String? = nil,
        countryCode: String? = nil,
        colo: String? = nil,
        tlsVersion: String? = nil,
        warpStatus: String? = nil,
        latencyMs: Int? = nil,
        sourceEndpoint: String = "claude.ai/cdn-cgi/trace",
        errorMessage: String? = nil
    ) {
        self.reachable = reachable
        self.exitIP = exitIP
        self.countryCode = countryCode
        self.colo = colo
        self.tlsVersion = tlsVersion
        self.warpStatus = warpStatus
        self.latencyMs = latencyMs
        self.sourceEndpoint = sourceEndpoint
        self.errorMessage = errorMessage
    }
}

public struct AnthropicAPIHealth: Equatable, Sendable {
    public var reachable: Bool = false
    public var statusCode: Int?
    public var latencyMs: Int?
    public var isGeoBlocked: Bool = false
    public var errorMessage: String?

    public init(
        reachable: Bool = false,
        statusCode: Int? = nil,
        latencyMs: Int? = nil,
        isGeoBlocked: Bool = false,
        errorMessage: String? = nil
    ) {
        self.reachable = reachable
        self.statusCode = statusCode
        self.latencyMs = latencyMs
        self.isGeoBlocked = isGeoBlocked
        self.errorMessage = errorMessage
    }
}

public struct IPGeoEnrichment: Equatable, Sendable {
    public var ip: String
    public var countryCode: String?
    public var city: String?
    public var region: String?
    public var org: String?
    public var asn: String?
    public var isHostingOrDatacenter: Bool = false

    public init(
        ip: String,
        countryCode: String? = nil,
        city: String? = nil,
        region: String? = nil,
        org: String? = nil,
        asn: String? = nil,
        isHostingOrDatacenter: Bool = false
    ) {
        self.ip = ip
        self.countryCode = countryCode
        self.city = city
        self.region = region
        self.org = org
        self.asn = asn
        self.isHostingOrDatacenter = isHostingOrDatacenter
    }
}

public struct DNSInspectionResult: Equatable, Sendable {
    public var claudeResolvedIPs: [String] = []
    public var apiResolvedIPs: [String] = []
    public var isFakeIP: Bool = false
    public var isBlackholed: Bool = false
    public var isSuspectedPollution: Bool = false
    public var detail: String = "正常"

    public init(
        claudeResolvedIPs: [String] = [],
        apiResolvedIPs: [String] = [],
        isFakeIP: Bool = false,
        isBlackholed: Bool = false,
        isSuspectedPollution: Bool = false,
        detail: String = "正常"
    ) {
        self.claudeResolvedIPs = claudeResolvedIPs
        self.apiResolvedIPs = apiResolvedIPs
        self.isFakeIP = isFakeIP
        self.isBlackholed = isBlackholed
        self.isSuspectedPollution = isSuspectedPollution
        self.detail = detail
    }
}

public struct ClaudeProcessStatus: Equatable, Sendable {
    public var isRunning: Bool = false
    public var isFrozen: Bool = false
    public var pids: [Int32] = []
    public var mainPID: Int32?

    public init(isRunning: Bool = false, isFrozen: Bool = false, pids: [Int32] = [], mainPID: Int32? = nil) {
        self.isRunning = isRunning
        self.isFrozen = isFrozen
        self.pids = pids
        self.mainPID = mainPID
    }

    public var summaryText: String {
        if !isRunning { return "未运行" }
        if isFrozen { return "已冻结保护 (\(pids.count) 进程)" }
        return "运行中 (\(pids.count) 进程)"
    }
}

public struct NetworkSnapshot: Equatable, Sendable {
    public var timestamp: Date = Date()
    public var systemProxy: SystemProxyStatus = SystemProxyStatus()
    public var tunStatus: TunInterfaceStatus = TunInterfaceStatus()
    public var clashStatus: ClashControllerStatus = ClashControllerStatus()
    public var proxyPortReachable: Bool = false
    public var activeProxyPortUsed: Int?
    public var claudeTrace: ClaudeTraceResult = ClaudeTraceResult()
    public var apiHealth: AnthropicAPIHealth = AnthropicAPIHealth()
    public var directIP: String?
    public var directCountryCode: String?
    public var directIPv6: String?
    public var geoEnrichment: IPGeoEnrichment?
    public var dnsInspection: DNSInspectionResult = DNSInspectionResult()
    public var claudeProcess: ClaudeProcessStatus = ClaudeProcessStatus()
    public var probeUsedBypassWhileProtected: Bool = false

    public init() {}

    public var effectiveCountryCode: String? {
        claudeTrace.countryCode?.uppercased() ?? geoEnrichment?.countryCode?.uppercased()
    }

    public var effectiveExitIP: String? {
        claudeTrace.exitIP ?? geoEnrichment?.ip
    }

    public var activeRouteModeText: String {
        if systemProxy.isAnyEnabled && tunStatus.isTunActive {
            return "系统代理 + TUN 双在线"
        } else if systemProxy.isAnyEnabled {
            return "系统代理 (\(systemProxy.summaryText))"
        } else if tunStatus.isTunActive {
            return tunStatus.summaryText
        } else {
            return "无代理 / 直连"
        }
    }
}
