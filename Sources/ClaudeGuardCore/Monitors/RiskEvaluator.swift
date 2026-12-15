import Foundation

public struct RiskBaseline: Equatable, Sendable {
    public var previousSafeExitIP: String?
    public var previousSafeCountry: String?
    public var lastKnownDirectIP: String?
    public var hadTunPreviously: Bool = false

    public init(
        previousSafeExitIP: String? = nil,
        previousSafeCountry: String? = nil,
        lastKnownDirectIP: String? = nil,
        hadTunPreviously: Bool = false
    ) {
        self.previousSafeExitIP = previousSafeExitIP
        self.previousSafeCountry = previousSafeCountry
        self.lastKnownDirectIP = lastKnownDirectIP
        self.hadTunPreviously = hadTunPreviously
    }
}

public enum RiskEvaluator {
    public static func evaluate(
        snapshot: NetworkSnapshot,
        config: ProtectionConfig,
        baseline: RiskBaseline
    ) -> RiskAssessment {
        var findings: [RiskFinding] = []

        let hasSystemProxy = snapshot.systemProxy.isAnyEnabled || config.useCustomProxyOverride
        let hasTun = snapshot.tunStatus.isTunActive

        // 1. Proxy / TUN availability check according to user expectation
        if config.checkProxyOffline {
            switch config.proxyExpectationMode {
            case .auto:
                if !hasSystemProxy && !hasTun {
                    findings.append(RiskFinding(
                        category: .proxyOffline,
                        severity: .criticalTrip,
                        title: "代理与 TUN 均已断开",
                        detail: "系统代理未开启且未检测到 TUN 虚拟网卡，Claude 将暴露本机直连 IP。"
                    ))
                } else if hasSystemProxy && !hasTun && !snapshot.proxyPortReachable {
                    findings.append(RiskFinding(
                        category: .proxyOffline,
                        severity: .criticalTrip,
                        title: "本地代理端口失联",
                        detail: "代理端口 \(snapshot.activeProxyPortUsed.map(String.init) ?? "-") 无响应（Clash 可能已退出或崩溃）。"
                    ))
                }
            case .systemProxyOnly:
                if !hasSystemProxy {
                    findings.append(RiskFinding(
                        category: .proxyOffline,
                        severity: .criticalTrip,
                        title: "系统代理已关闭",
                        detail: "已配置为严格要求系统代理在线，但当前 macOS 系统代理已关闭。"
                    ))
                } else if !snapshot.proxyPortReachable {
                    findings.append(RiskFinding(
                        category: .proxyOffline,
                        severity: .criticalTrip,
                        title: "系统代理端口失联",
                        detail: "代理端口 \(snapshot.activeProxyPortUsed.map(String.init) ?? "-") 无法连接。"
                    ))
                }
            case .tunOnly:
                if !hasTun {
                    findings.append(RiskFinding(
                        category: .tunDropped,
                        severity: .criticalTrip,
                        title: "Clash TUN 网卡离线",
                        detail: "已配置为严格要求 TUN 模式在线，但当前未检测到有效的 utun 接管路由。"
                    ))
                }
            }
        }

        // 2. TUN unexpectedly dropped while previously in TUN-only mode
        if config.checkTunDropped && baseline.hadTunPreviously && !hasTun && !hasSystemProxy {
            if !findings.contains(where: { $0.category == .proxyOffline || $0.category == .tunDropped }) {
                findings.append(RiskFinding(
                    category: .tunDropped,
                    severity: .criticalTrip,
                    title: "TUN 虚拟网卡意外断开",
                    detail: "先前处于 TUN 接管模式，当前路由已回落到物理网卡 \(snapshot.tunStatus.defaultRouteInterface ?? "en0")。"
                ))
            }
        }

        // 3. System Proxy ExceptionsList (bypass list) accidentally contains Claude/Anthropic domains
        if config.checkProxyBypassListForClaude && snapshot.systemProxy.isAnyEnabled && snapshot.systemProxy.bypassesClaudeDomain {
            findings.append(RiskFinding(
                category: .proxyBypassList,
                severity: .criticalTrip,
                title: "系统代理忽略列表包含 Claude 域名",
                detail: "macOS 代理绕过列表（ExceptionsList）命中了 Claude/Anthropic 域名，流量会绕过代理直连。"
            ))
        }

        // 4. Clash / Mihomo Controller deep checks
        if snapshot.clashStatus.isConnected {
            if config.checkClashDirectMode && snapshot.clashStatus.mode == "direct" {
                findings.append(RiskFinding(
                    category: .clashDirectMode,
                    severity: .criticalTrip,
                    title: "Clash 已切换至 DIRECT 直连模式",
                    detail: "检测到 Clash/Mihomo 当前运行在全局直连模式，Claude 流量将直接暴露本机真实 IP。"
                ))
            }

            if config.checkClashClaudeChainDirect {
                let directConns = snapshot.clashStatus.activeClaudeConnections.filter(\.isDirect)
                if !directConns.isEmpty {
                    let hosts = Array(Set(directConns.map(\.host))).sorted().joined(separator: ", ")
                    findings.append(RiskFinding(
                        category: .clashChainDirect,
                        severity: .criticalTrip,
                        title: "Clash 将 Claude 流量分流到了 DIRECT",
                        detail: "活跃连接 (\(hosts)) 命中了 DIRECT 直连策略，发生分流规则泄露！"
                    ))
                }
            }

            if config.checkClashBlockedNodeKeywords && !config.blockedNodeKeywords.isEmpty {
                // Prefer actual active Claude connection chains; only fall back to activeClaudeNode if the matched group
                // is dedicated to Claude/Anthropic/AI (avoid false alarms when general PROXY/节点选择 uses HK while Claude has its own rule!)
                let nodeCandidates: [String]
                if !snapshot.clashStatus.activeClaudeConnections.isEmpty {
                    nodeCandidates = snapshot.clashStatus.activeClaudeConnections.flatMap(\.chains)
                } else if let grp = snapshot.clashStatus.activeClaudeGroup?.lowercased(),
                          (grp.contains("claude") || grp.contains("anthropic") || grp == "ai" || grp.contains("ai ")),
                          let node = snapshot.clashStatus.activeClaudeNode {
                    nodeCandidates = [node]
                } else {
                    nodeCandidates = []
                }

                if let matched = findBlockedKeyword(in: nodeCandidates, keywords: config.blockedNodeKeywords) {
                    findings.append(RiskFinding(
                        category: .clashBlockedNode,
                        severity: .criticalTrip,
                        title: "Clash 节点命中高危关键词「\(matched.keyword)」",
                        detail: "Claude 正在使用节点「\(matched.nodeName)」，已触发高危地区/节点拦截规则。"
                    ))
                }
            }
        }

        // 5. Claude route exit IP & country checks
        if snapshot.claudeTrace.reachable {
            let exitIP = snapshot.effectiveExitIP
            let country = snapshot.effectiveCountryCode
            let isRecoveryCanary = snapshot.claudeTrace.sourceEndpoint.contains("恢复探测")

            // 5a. Direct IP leak check (Compare Claude exit IP against known real direct IP)
            let referenceDirectIP = snapshot.directIP ?? baseline.lastKnownDirectIP
            if config.checkDirectIPLeak, let exitIP, let directIP = referenceDirectIP, exitIP == directIP {
                findings.append(RiskFinding(
                    category: .directIPLeak,
                    severity: .criticalTrip,
                    title: "严重：检测到直连 IP 泄露！",
                    detail: "Claude 路由出口 IP (\(exitIP)) 与本机真实直连 IP 完全一致，流量未经过代理服务器！"
                ))
            }

            // 5b. Blocked country check (High-risk regions: CN, HK, MO, RU, etc.)
            if config.checkBlockedCountries, let country, config.blockedCountries.contains(country) {
                findings.append(RiskFinding(
                    category: .blockedCountry,
                    severity: .criticalTrip,
                    title: "出口地区属于 Anthropic 高危封号区：\(CountryCatalog.displayName(for: country))",
                    detail: "当前出口 IP \(exitIP ?? "-") 归属 \(CountryCatalog.displayName(for: country))，极易触发风控封号。"
                ))
            }

            // 5c. Whitelist country check
            if config.checkAllowedCountryWhitelist, let country, !config.allowedCountries.isEmpty, !config.allowedCountries.contains(country) {
                if !findings.contains(where: { $0.category == .blockedCountry }) {
                    findings.append(RiskFinding(
                        category: .nonWhitelistedCountry,
                        severity: .criticalTrip,
                        title: "出口地区不在安全白名单：\(CountryCatalog.displayName(for: country))",
                        detail: "当前出口地区 \(country) 未在允许列表中，已按白名单策略触发断网保护。"
                    ))
                }
            }

            // 5d. Locked Exit IP / IP drift check (downgraded to advisory during recovery canary probe, since cloudflare.com may use a different Clash group than claude.ai)
            if let lockedIP = config.lockedExitIP, !lockedIP.isEmpty, let exitIP, exitIP != lockedIP {
                findings.append(RiskFinding(
                    category: .exitIPChanged,
                    severity: isRecoveryCanary ? .warning : .criticalTrip,
                    title: isRecoveryCanary ? "复检探针出口与锁定 IP 不同" : "出口 IP 偏离锁定值",
                    detail: isRecoveryCanary
                        ? "保护期间经通用探针测得出口 \(exitIP)（锁定值 \(lockedIP)）；解除保护后将重新按 claude.ai 实际规则校验。"
                        : "已锁定安全出口 IP \(lockedIP)，当前漂移为 \(exitIP)。"
                ))
            } else if config.checkExitIPChanged, let prevIP = baseline.previousSafeExitIP, let exitIP, exitIP != prevIP {
                findings.append(RiskFinding(
                    category: .exitIPChanged,
                    severity: isRecoveryCanary ? .warning : .criticalTrip,
                    title: isRecoveryCanary ? "复检探针出口 IP 与保护前不同" : "检测到出口 IP 突然跳变",
                    detail: isRecoveryCanary
                        ? "保护期间通用探针出口为 \(exitIP)（保护前 claude.ai 出口为 \(prevIP)）；确认代理正常后可点击「解除保护」重测 claude.ai。"
                        : "Claude 出口 IP 从 \(prevIP) 跳变为 \(exitIP)（防止节点频繁切换触发风控）。"
                ))
            }

            // 5e. Locked Country / Country drift check
            if let lockedCountry = config.lockedExitCountry?.uppercased(), !lockedCountry.isEmpty, let country, country != lockedCountry {
                findings.append(RiskFinding(
                    category: .exitCountryChanged,
                    severity: isRecoveryCanary ? .warning : .criticalTrip,
                    title: isRecoveryCanary ? "复检探针地区与锁定国家不同" : "出口国家偏离锁定值",
                    detail: isRecoveryCanary
                        ? "保护期间通用探针测得 \(CountryCatalog.displayName(for: country))（锁定值 \(CountryCatalog.displayName(for: lockedCountry))）。"
                        : "已锁定国家 \(CountryCatalog.displayName(for: lockedCountry))，当前变为 \(CountryCatalog.displayName(for: country))。"
                ))
            } else if config.checkExitCountryChanged, let prevCountry = baseline.previousSafeCountry, let country, country != prevCountry {
                findings.append(RiskFinding(
                    category: .exitCountryChanged,
                    severity: isRecoveryCanary ? .warning : .criticalTrip,
                    title: isRecoveryCanary ? "复检探针地区与保护前基准不同" : "出口国家发生跨区跳变",
                    detail: isRecoveryCanary
                        ? "保护期间通用探针走 \(CountryCatalog.displayName(for: country))（保护前 claude.ai 基准为 \(CountryCatalog.displayName(for: prevCountry))），这在 Clash 分流模式下属正常现象；确认无误后可点击「解除保护」。"
                        : "Claude 出口地区从 \(CountryCatalog.displayName(for: prevCountry)) 跳变为 \(CountryCatalog.displayName(for: country))。"
                ))
            }

            // 5f. IPv6 Leak Check
            if config.checkIPv6Leak {
                if snapshot.claudeTrace.isIPv6Exit {
                    if let directV6 = snapshot.directIPv6, directV6 == exitIP {
                        findings.append(RiskFinding(
                            category: .ipv6Leak,
                            severity: .criticalTrip,
                            title: "检测到公网 IPv6 直连泄露",
                            detail: "Claude 通过本机公网 IPv6 (\(exitIP ?? "-")) 绕过了 IPv4 代理直连！"
                        ))
                    } else if snapshot.tunStatus.hasPublicIPv6OnPhysicalInterface,
                              let exitIP,
                              snapshot.tunStatus.physicalIPv6Addresses.contains(exitIP) {
                        findings.append(RiskFinding(
                            category: .ipv6Leak,
                            severity: .criticalTrip,
                            title: "检测到物理网卡公网 IPv6 泄露",
                            detail: "Claude 出口 IPv6 (\(exitIP)) 与本机物理网卡 IPv6 一致！"
                        ))
                    }
                } else if snapshot.tunStatus.hasPublicIPv6OnPhysicalInterface && !hasTun && !hasSystemProxy {
                    findings.append(RiskFinding(
                        category: .ipv6Leak,
                        severity: .warning,
                        title: "本机存在公网 IPv6 地址",
                        detail: "物理网卡分配了公网 IPv6 (\(snapshot.tunStatus.physicalIPv6Addresses.first ?? "-"))，若代理失效可能经 IPv6 泄露。"
                    ))
                }
            }

            // 5g. Datacenter / WARP Advisory
            if config.warnOnDatacenterOrWarpAnomaly {
                if snapshot.claudeTrace.warpStatus == "on" || snapshot.claudeTrace.warpStatus == "plus" {
                    findings.append(RiskFinding(
                        category: .warpOrDatacenterWarning,
                        severity: .warning,
                        title: "出口经过 Cloudflare WARP",
                        detail: "WARP 共享出口 IP 风控风险较高，建议确认 Claude 账号稳定性。"
                    ))
                } else if let geo = snapshot.geoEnrichment, geo.isHostingOrDatacenter {
                    findings.append(RiskFinding(
                        category: .warpOrDatacenterWarning,
                        severity: .info,
                        title: "出口为云机房 IP (\(geo.org ?? geo.asn ?? "Hosting"))",
                        detail: "当前出口识别为常见云厂商/IDC IP，如遇到验证增多可更换住宅或冷门 VPS 节点。"
                    ))
                }
            }
        } else {
            // Claude trace probe failed / timed out while local proxy & Clash are STILL online.
            // A slow/jittery remote tunnel does NOT fall back to direct or leak local IP, so only trip if user explicitly opts into tripOnProbeTimeout!
            if !findings.contains(where: { $0.category == .proxyOffline || $0.category == .tunDropped }) {
                findings.append(RiskFinding(
                    category: .claudeUnreachable,
                    severity: config.tripOnProbeTimeout ? .softTrip : .warning,
                    title: config.tripOnProbeTimeout ? "Claude 代理链路探测失败" : "Claude 链路探测超时（代理仍在线，无直连风险）",
                    detail: (snapshot.claudeTrace.errorMessage ?? "通过代理探测 claude.ai 超时") + (config.tripOnProbeTimeout ? "" : "；本地代理与分流策略正常，不触发强制断网。")
                ))
            }
        }

        // 6. Anthropic API Geo-Block / 403 / 451 Check
        if config.checkAnthropicEndpointHealth && snapshot.apiHealth.isGeoBlocked {
            findings.append(RiskFinding(
                category: .anthropicGeoBlocked,
                severity: .criticalTrip,
                title: "Anthropic API 返回风控/地区封锁 (HTTP \(snapshot.apiHealth.statusCode ?? 403))",
                detail: snapshot.apiHealth.errorMessage ?? "当前出口 IP 可能已被 Anthropic 封锁或限制地区访问。"
            ))
        }

        // 7. DNS Pollution Check (only when not currently blackholed by ourselves)
        if config.checkDNSPollution && snapshot.dnsInspection.isSuspectedPollution && !snapshot.dnsInspection.isBlackholed {
            findings.append(RiskFinding(
                category: .dnsPollution,
                severity: .softTrip,
                title: "检测到 Claude 域名疑似 DNS 污染",
                detail: snapshot.dnsInspection.detail
            ))
        }

        return RiskAssessment(timestamp: snapshot.timestamp, findings: findings)
    }

    public static func findBlockedKeyword(in nodeNames: [String], keywords: [String]) -> (nodeName: String, keyword: String)? {
        let cleanedKeywords = keywords
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for name in nodeNames {
            // Skip built-in Clash policy names handled separately
            let upper = name.uppercased()
            if upper == "DIRECT" || upper == "REJECT" || upper == "REJECT-DROP" { continue }

            for kw in cleanedKeywords {
                if kw.count <= 2 && kw.allSatisfy(\.isASCII) {
                    // For short 2-letter ASCII codes like HK, CN, MO, RU: match word boundary so "Think" doesn't match "HK"!
                    let pattern = "(?<![A-Za-z])" + NSRegularExpression.escapedPattern(for: kw) + "(?![A-Za-z])"
                    if name.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil {
                        return (name, kw)
                    }
                } else {
                    if name.localizedCaseInsensitiveContains(kw) {
                        return (name, kw)
                    }
                }
            }
        }
        return nil
    }
}
