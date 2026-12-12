import Foundation
import Darwin

public actor NetworkProbeEngine {
    private var geoCache: [String: IPGeoEnrichment] = [:]
    private var lastDirectIPFetchAt: Date = .distantPast
    private var cachedDirectIP: String?
    private var cachedDirectCountry: String?
    private var cachedDirectIPv6: String?

    public init() {}

    public var lastKnownDirectIP: String? {
        cachedDirectIP
    }

    public func runFullProbe(
        config: ProtectionConfig,
        systemProxy: SystemProxyStatus,
        tunStatus: TunInterfaceStatus,
        clashStatus: ClashControllerStatus,
        isCurrentlyProtected: Bool
    ) async -> NetworkSnapshot {
        var snapshot = NetworkSnapshot()
        snapshot.timestamp = Date()
        snapshot.systemProxy = systemProxy
        snapshot.tunStatus = tunStatus
        snapshot.clashStatus = clashStatus

        // Determine proxy endpoint for probing
        let explicitProxy: (scheme: String, host: String, port: Int)?
        if config.useCustomProxyOverride {
            explicitProxy = ("http", config.customProxyHost, config.customProxyPort)
        } else if let sysEp = systemProxy.primaryEndpoint {
            explicitProxy = sysEp
        } else if isCurrentlyProtected, let clashPort = clashStatus.mixedPort, clashPort > 0 {
            // While pf/hosts lock is active in TUN mode, probe via Clash mixed-port so recovery checks bypass local /etc/hosts!
            explicitProxy = ("http", "127.0.0.1", clashPort)
            snapshot.probeUsedBypassWhileProtected = true
        } else {
            explicitProxy = nil
        }

        // Check local proxy port reachability
        if let ep = explicitProxy {
            snapshot.activeProxyPortUsed = ep.port
            snapshot.proxyPortReachable = await Self.checkTCPPortReachable(host: ep.host, port: ep.port, timeoutSeconds: 1.5)
        } else if let clashPort = clashStatus.mixedPort, clashPort > 0 {
            snapshot.activeProxyPortUsed = clashPort
            snapshot.proxyPortReachable = await Self.checkTCPPortReachable(host: "127.0.0.1", port: clashPort, timeoutSeconds: 1.5)
        } else {
            snapshot.proxyPortReachable = false
        }

        let shouldProbeClaudeRoute = (explicitProxy != nil && snapshot.proxyPortReachable) || tunStatus.isTunActive

        // Run probes in parallel
        async let traceTask: ClaudeTraceResult = {
            if shouldProbeClaudeRoute {
                // While protected, /etc/hosts blackholes claude.ai (which Mihomo also reads via use-system-hosts),
                // so recovery verification must probe a neutral non-blackholed canary through the proxy!
                let useNeutralCanary = isCurrentlyProtected
                return await Self.probeClaudeTrace(
                    proxyEndpoint: explicitProxy,
                    timeoutSeconds: config.probeTimeoutSeconds,
                    useNeutralCanary: useNeutralCanary
                )
            } else {
                return ClaudeTraceResult(
                    reachable: false,
                    errorMessage: "未检测到可用代理或 TUN，已跳过对 Claude 的探测以防直连泄露"
                )
            }
        }()

        async let apiTask: AnthropicAPIHealth = {
            if shouldProbeClaudeRoute && config.checkAnthropicEndpointHealth && !isCurrentlyProtected {
                return await Self.probeAnthropicAPIHealth(
                    proxyEndpoint: explicitProxy,
                    timeoutSeconds: config.probeTimeoutSeconds
                )
            } else {
                return AnthropicAPIHealth(reachable: shouldProbeClaudeRoute, statusCode: nil, latencyMs: nil)
            }
        }()

        async let dnsTask: DNSInspectionResult = {
            if config.checkDNSPollution {
                return await Self.inspectDNS()
            }
            return DNSInspectionResult()
        }()

        async let directTask: (ip: String?, country: String?, ipv6: String?) = {
            await self.refreshDirectIPIfAppropriate(tunActive: tunStatus.isTunActive, timeoutSeconds: min(3.0, config.probeTimeoutSeconds))
        }()

        let (trace, apiHealth, dnsResult, directInfo) = await (traceTask, apiTask, dnsTask, directTask)
        snapshot.claudeTrace = trace
        snapshot.apiHealth = apiHealth
        snapshot.dnsInspection = dnsResult
        snapshot.directIP = directInfo.ip
        snapshot.directCountryCode = directInfo.country
        snapshot.directIPv6 = directInfo.ipv6

        if let exitIP = trace.exitIP {
            snapshot.geoEnrichment = await fetchGeoEnrichmentCached(
                ip: exitIP,
                proxyEndpoint: explicitProxy,
                timeoutSeconds: 3.5
            )
        }

        return snapshot
    }

    // MARK: - Direct IP (Never touches Claude domains!)

    private func refreshDirectIPIfAppropriate(tunActive: Bool, timeoutSeconds: Double) async -> (String?, String?, String?) {
        // When TUN is active, even proxy-disabled URLSession goes through TUN, so keep last known real direct IP.
        if tunActive {
            return (cachedDirectIP, cachedDirectCountry, cachedDirectIPv6)
        }
        // Cache direct IP for 45 seconds to keep network overhead minimal
        if Date().timeIntervalSince(lastDirectIPFetchAt) < 45, cachedDirectIP != nil {
            return (cachedDirectIP, cachedDirectCountry, cachedDirectIPv6)
        }

        let session = Self.makeSession(proxyEndpoint: nil, forceDirect: true, timeoutSeconds: timeoutSeconds)
        defer { session.invalidateAndCancel() }

        var directIP: String?
        let directCountry: String? = nil

        // Query domestic-reachable neutral endpoints via TRUE direct session (never touches Anthropic/Claude)
        let ipv4Candidates = [
            "https://ipinfo.io/ip",
            "http://ip.3322.net",
            "https://api-ipv4.ip.sb/ip"
        ]
        for urlString in ipv4Candidates {
            guard let url = URL(string: urlString) else { continue }
            var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse,
               (200..<300).contains(http.statusCode),
               let rawText = String(data: data, encoding: .utf8),
               let parsed = Self.parseDirectIPResponse(rawText),
               !parsed.contains(":") {
                directIP = parsed
                break
            }
        }

        // Also probe true direct IPv6 (helpful for real IPv6 leak detection)
        var directIPv6: String?
        if let v6URL = URL(string: "https://myip.ipip.net/ip") {
            var req = URLRequest(url: v6URL, timeoutInterval: timeoutSeconds)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse,
               (200..<300).contains(http.statusCode),
               let rawText = String(data: data, encoding: .utf8),
               let parsed = Self.parseDirectIPResponse(rawText) {
                if parsed.contains(":") {
                    directIPv6 = parsed
                } else if directIP == nil {
                    directIP = parsed
                }
            }
        }

        if let ip = directIP {
            cachedDirectIP = ip
            cachedDirectCountry = directCountry
            if let v6 = directIPv6 {
                cachedDirectIPv6 = v6
            }
            lastDirectIPFetchAt = Date()
        } else if let v6 = directIPv6 {
            cachedDirectIPv6 = v6
            lastDirectIPFetchAt = Date()
        }
        return (cachedDirectIP, cachedDirectCountry, cachedDirectIPv6)
    }

    public static func parseDirectIPResponse(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // Handle JSON format like {"ip":"2408:..."}
        if trimmed.hasPrefix("{"),
           let data = trimmed.data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let ip = (json["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           isPlainIPAddress(ip) {
            return ip
        }

        // Handle plain single-line IP response
        let firstLine = trimmed.split(whereSeparator: \.isNewline).first.map(String.init)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return isPlainIPAddress(firstLine) ? firstLine : nil
    }

    public static func isPlainIPAddress(_ value: String) -> Bool {
        guard !value.isEmpty, !value.contains("/") else { return false }
        var in4 = in_addr()
        var in6 = in6_addr()
        return inet_pton(AF_INET, value, &in4) == 1 || inet_pton(AF_INET6, value, &in6) == 1
    }

    // MARK: - Geo Enrichment (Cached per exit IP)

    private func fetchGeoEnrichmentCached(
        ip: String,
        proxyEndpoint: (scheme: String, host: String, port: Int)?,
        timeoutSeconds: Double
    ) async -> IPGeoEnrichment? {
        if let existing = geoCache[ip] {
            return existing
        }
        guard let encoded = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let url = URL(string: "https://ipwho.is/\(encoded)") else {
            return nil
        }
        let session = Self.makeSession(proxyEndpoint: proxyEndpoint, forceDirect: false, timeoutSeconds: timeoutSeconds)
        defer { session.invalidateAndCancel() }

        var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
        req.setValue("ClaudeGuard/1.0", forHTTPHeaderField: "User-Agent")

        guard let (data, resp) = try? await session.data(for: req),
              let http = resp as? HTTPURLResponse,
              (200..<300).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (json["success"] as? Bool) != false else {
            return nil
        }

        let countryCode = (json["country_code"] as? String)?.uppercased()
        let city = json["city"] as? String
        let region = json["region"] as? String
        let connection = json["connection"] as? [String: Any]
        let org = (connection?["org"] as? String) ?? (connection?["isp"] as? String)
        let asnNum = connection?["asn"] as? Int
        let asn = asnNum.map { "AS\($0)" }

        let orgLower = (org ?? "").lowercased()
        let hostingKeywords = ["amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean", "linode", "vultr", "hetzner", "ovh", "oracle cloud", "alibaba", "tencent", "choopa", "m247", "datacamp", "leaseweb"]
        let isHosting = hostingKeywords.contains { orgLower.contains($0) }

        let enriched = IPGeoEnrichment(
            ip: ip,
            countryCode: countryCode,
            city: city,
            region: region,
            org: org,
            asn: asn,
            isHostingOrDatacenter: isHosting
        )
        if geoCache.count > 64 { geoCache.removeAll() }
        geoCache[ip] = enriched
        return enriched
    }

    // MARK: - Static Probes & Pure Parsers

    public static func probeClaudeTrace(
        proxyEndpoint: (scheme: String, host: String, port: Int)?,
        timeoutSeconds: Double,
        useNeutralCanary: Bool = false
    ) async -> ClaudeTraceResult {
        let primaryURLString = useNeutralCanary
            ? "https://www.cloudflare.com/cdn-cgi/trace"
            : "https://claude.ai/cdn-cgi/trace"
        let sourceLabel = useNeutralCanary ? "cloudflare.com/cdn-cgi/trace (恢复探测)" : "claude.ai/cdn-cgi/trace"

        let session = makeSession(proxyEndpoint: proxyEndpoint, forceDirect: false, timeoutSeconds: timeoutSeconds)
        defer { session.invalidateAndCancel() }

        let start = CFAbsoluteTimeGetCurrent()
        guard let url = URL(string: primaryURLString) else {
            return ClaudeTraceResult(reachable: false, sourceEndpoint: sourceLabel, errorMessage: "无效 URL")
        }

        var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.setValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", forHTTPHeaderField: "User-Agent")

        do {
            let (data, response) = try await session.data(for: req)
            let latencyMs = Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded())
            guard let http = response as? HTTPURLResponse else {
                return ClaudeTraceResult(reachable: false, latencyMs: latencyMs, sourceEndpoint: sourceLabel, errorMessage: "无 HTTP 响应")
            }
            guard (200..<300).contains(http.statusCode),
                  let text = String(data: data, encoding: .utf8) else {
                return ClaudeTraceResult(
                    reachable: false,
                    latencyMs: latencyMs,
                    sourceEndpoint: sourceLabel,
                    errorMessage: "探测返回 HTTP \(http.statusCode)"
                )
            }
            let fields = parseCloudflareTraceFields(text)
            guard let ip = fields["ip"], !ip.isEmpty else {
                return ClaudeTraceResult(
                    reachable: false,
                    latencyMs: latencyMs,
                    sourceEndpoint: sourceLabel,
                    errorMessage: "无法从 Trace 解析出口 IP"
                )
            }
            return ClaudeTraceResult(
                reachable: true,
                exitIP: ip,
                countryCode: fields["loc"]?.uppercased(),
                colo: fields["colo"],
                tlsVersion: fields["tls"],
                warpStatus: fields["warp"],
                latencyMs: latencyMs,
                sourceEndpoint: sourceLabel,
                errorMessage: nil
            )
        } catch {
            let latencyMs = Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded())
            return ClaudeTraceResult(
                reachable: false,
                latencyMs: latencyMs,
                sourceEndpoint: sourceLabel,
                errorMessage: error.localizedDescription
            )
        }
    }

    public static func probeAnthropicAPIHealth(
        proxyEndpoint: (scheme: String, host: String, port: Int)?,
        timeoutSeconds: Double
    ) async -> AnthropicAPIHealth {
        let session = makeSession(proxyEndpoint: proxyEndpoint, forceDirect: false, timeoutSeconds: timeoutSeconds)
        defer { session.invalidateAndCancel() }

        guard let url = URL(string: "https://api.anthropic.com/v1/messages") else {
            return AnthropicAPIHealth(reachable: false, errorMessage: "无效 API URL")
        }
        var req = URLRequest(url: url, timeoutInterval: timeoutSeconds)
        req.httpMethod = "HEAD"
        req.cachePolicy = .reloadIgnoringLocalCacheData

        let start = CFAbsoluteTimeGetCurrent()
        do {
            let (_, resp) = try await session.data(for: req)
            let latency = Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded())
            guard let http = resp as? HTTPURLResponse else {
                return AnthropicAPIHealth(reachable: false, latencyMs: latency, errorMessage: "无 HTTP 响应")
            }
            let code = http.statusCode
            let isGeoBlocked = (code == 403 || code == 451)
            // HEAD /v1/messages normally returns 405, 401, 400, or 404 when reachable & unblocked
            let reachable = !isGeoBlocked && code < 500
            return AnthropicAPIHealth(
                reachable: reachable,
                statusCode: code,
                latencyMs: latency,
                isGeoBlocked: isGeoBlocked,
                errorMessage: isGeoBlocked ? "Anthropic API 返回 HTTP \(code)（疑似风控或地区封锁）" : (reachable ? nil : "HTTP \(code)")
            )
        } catch {
            let latency = Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded())
            return AnthropicAPIHealth(reachable: false, latencyMs: latency, errorMessage: error.localizedDescription)
        }
    }

    public static func parseCloudflareTraceFields(_ text: String) -> [String: String] {
        var dict: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
            let val = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if !key.isEmpty {
                dict[key] = val
            }
        }
        return dict
    }

    public static func makeSession(
        proxyEndpoint: (scheme: String, host: String, port: Int)?,
        forceDirect: Bool,
        timeoutSeconds: Double
    ) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeoutSeconds
        cfg.timeoutIntervalForResource = timeoutSeconds + 1.0
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false

        if forceDirect {
            // IMPORTANT on macOS CFNetwork: an empty dictionary [:] truly disables the system proxy,
            // whereas passing keys like HTTPEnable=0 can still fall through to macOS System Proxy!
            cfg.connectionProxyDictionary = [:]
        } else if let ep = proxyEndpoint {
            if ep.scheme == "socks5" {
                cfg.connectionProxyDictionary = [
                    kCFNetworkProxiesHTTPEnable as String: 0,
                    kCFNetworkProxiesHTTPSEnable as String: 0,
                    kCFNetworkProxiesSOCKSEnable as String: 1,
                    kCFNetworkProxiesSOCKSProxy as String: ep.host,
                    kCFNetworkProxiesSOCKSPort as String: ep.port
                ]
            } else {
                cfg.connectionProxyDictionary = [
                    kCFNetworkProxiesHTTPEnable as String: 1,
                    kCFNetworkProxiesHTTPProxy as String: ep.host,
                    kCFNetworkProxiesHTTPPort as String: ep.port,
                    kCFNetworkProxiesHTTPSEnable as String: 1,
                    kCFNetworkProxiesHTTPSProxy as String: ep.host,
                    kCFNetworkProxiesHTTPSPort as String: ep.port
                ]
            }
        }
        return URLSession(configuration: cfg)
    }

    public static func checkTCPPortReachable(host: String, port: Int, timeoutSeconds: Double = 1.5) async -> Bool {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: checkTCPPortReachableSync(host: host, port: port, timeoutSeconds: timeoutSeconds))
            }
        }
    }

    public static func checkTCPPortReachableSync(host: String, port: Int, timeoutSeconds: Double = 1.5) -> Bool {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_family = AF_UNSPEC

        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, "\(port)", &hints, &res) == 0, let first = res else {
            return false
        }
        defer { freeaddrinfo(first) }

        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let current = ptr {
            let fd = Darwin.socket(current.pointee.ai_family, current.pointee.ai_socktype, current.pointee.ai_protocol)
            if fd >= 0 {
                let flags = fcntl(fd, F_GETFL, 0)
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
                let rc = Darwin.connect(fd, current.pointee.ai_addr, current.pointee.ai_addrlen)
                var connected = false
                if rc == 0 {
                    connected = true
                } else if errno == EINPROGRESS {
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    let pollRc = Darwin.poll(&pfd, 1, Int32(timeoutSeconds * 1000))
                    if pollRc > 0 {
                        var soError: Int32 = 0
                        var len = socklen_t(MemoryLayout<Int32>.size)
                        if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 && soError == 0 {
                            connected = true
                        }
                    }
                }
                Darwin.close(fd)
                if connected { return true }
            }
            ptr = current.pointee.ai_next
        }
        return false
    }

    // MARK: - DNS Inspection & Anthropic IP Validation

    public static func inspectDNS() async -> DNSInspectionResult {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let claudeIPs = resolveHostSync("claude.ai")
                let apiIPs = resolveHostSync("api.anthropic.com")
                let result = classifyDNSResolution(claudeIPs: claudeIPs, apiIPs: apiIPs)
                continuation.resume(returning: result)
            }
        }
    }

    public static func resolveHostSync(_ host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM

        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return []
        }
        defer { freeaddrinfo(first) }

        var ips = Set<String>()
        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let current = ptr {
            if let addr = current.pointee.ai_addr {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(addr, current.pointee.ai_addrlen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(decoding: hostBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                    if !ip.isEmpty { ips.insert(ip) }
                }
            }
            ptr = current.pointee.ai_next
        }
        return Array(ips).sorted()
    }

    public static func classifyDNSResolution(claudeIPs: [String], apiIPs: [String]) -> DNSInspectionResult {
        let all = claudeIPs + apiIPs
        if all.isEmpty {
            return DNSInspectionResult(claudeResolvedIPs: claudeIPs, apiResolvedIPs: apiIPs, detail: "本地未解析")
        }

        let blackholeIPs: Set<String> = ["0.0.0.0", "::", "127.0.0.1", "::1"]
        if all.allSatisfy({ blackholeIPs.contains($0) }) {
            return DNSInspectionResult(
                claudeResolvedIPs: claudeIPs,
                apiResolvedIPs: apiIPs,
                isBlackholed: true,
                detail: "Hosts 黑洞保护生效中"
            )
        }

        if all.contains(where: isClashFakeIP) {
            return DNSInspectionResult(
                claudeResolvedIPs: claudeIPs,
                apiResolvedIPs: apiIPs,
                isFakeIP: true,
                detail: "Clash Fake-IP 解析 (正常)"
            )
        }

        // Known valid Anthropic / Cloudflare IP prefixes
        let suspicious = all.filter { ip in
            !blackholeIPs.contains(ip) && !isClashFakeIP(ip) && !isKnownAnthropicOrCloudflareIP(ip)
        }

        if !suspicious.isEmpty {
            return DNSInspectionResult(
                claudeResolvedIPs: claudeIPs,
                apiResolvedIPs: apiIPs,
                isSuspectedPollution: true,
                detail: "疑似 DNS 污染或异常解析: \(suspicious.joined(separator: ", "))"
            )
        }

        return DNSInspectionResult(
            claudeResolvedIPs: claudeIPs,
            apiResolvedIPs: apiIPs,
            detail: "正常 (\(claudeIPs.first ?? apiIPs.first ?? "-"))"
        )
    }

    public static func isClashFakeIP(_ ip: String) -> Bool {
        // Clash/Mihomo Fake-IP range: 198.18.0.0/15 (198.18.x.x - 198.19.x.x)
        return ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.")
    }

    public static func isKnownAnthropicOrCloudflareIP(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        // Anthropic official BYOIP: 160.79.104.0/23 & 2607:6bc0::/48
        if lower.hasPrefix("160.79.104.") || lower.hasPrefix("160.79.105.") || lower.hasPrefix("2607:6bc0:") {
            return true
        }
        // Standard Cloudflare edge prefixes (in case Anthropic falls back to CF shared edge)
        let cfPrefixes = [
            "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "104.22.", "104.23.", "104.24.", "104.25.", "104.26.", "104.27.",
            "172.64.", "172.65.", "172.66.", "172.67.",
            "162.158.", "162.159.", "188.114.",
            "2606:4700:"
        ]
        return cfPrefixes.contains { lower.hasPrefix($0) }
    }
}
