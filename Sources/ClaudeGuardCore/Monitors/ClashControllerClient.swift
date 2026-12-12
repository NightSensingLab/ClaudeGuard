import Foundation

public enum ClashEndpoint: Equatable, Sendable {
    case unixSocket(String)
    case http(baseURL: String, secret: String)

    public var displayName: String {
        switch self {
        case .unixSocket(let path):
            return "Unix Socket (\((path as NSString).lastPathComponent))"
        case .http(let url, _):
            return url
        }
    }
}

public actor ClashControllerClient {
    private var cachedEndpoint: ClashEndpoint?

    public init() {}

    public func resetDiscoveryCache() {
        cachedEndpoint = nil
    }

    public func inspect(config: ProtectionConfig) async -> ClashControllerStatus {
        guard let endpoint = await resolveEndpoint(config: config) else {
            return ClashControllerStatus(
                isConnected: false,
                endpointDescription: "未发现 Clash/Mihomo 控制端口",
                errorMessage: "可在「代理与 Clash」页手动指定控制器地址或 Unix Socket"
            )
        }

        do {
            let configsData = try await performRequest(endpoint: endpoint, method: "GET", path: "/configs")
            let proxiesData = try? await performRequest(endpoint: endpoint, method: "GET", path: "/proxies")
            let connectionsData = try? await performRequest(endpoint: endpoint, method: "GET", path: "/connections")

            return Self.parseControllerSnapshot(
                endpointDescription: endpoint.displayName,
                configsData: configsData,
                proxiesData: proxiesData,
                connectionsData: connectionsData,
                preferredGroupNames: config.clashClaudeGroupNames
            )
        } catch {
            // Clear cached endpoint on failure so next cycle rediscovers (e.g. Clash Party restarted with new PID socket)
            cachedEndpoint = nil
            return ClashControllerStatus(
                isConnected: false,
                endpointDescription: endpoint.displayName,
                errorMessage: error.localizedDescription
            )
        }
    }

    public func closeClaudeConnections(config: ProtectionConfig) async -> Int {
        guard let endpoint = await resolveEndpoint(config: config) else {
            return 0
        }
        guard let connData = try? await performRequest(endpoint: endpoint, method: "GET", path: "/connections") else {
            return 0
        }
        let claudeConns = Self.parseClaudeConnections(from: connData).claudeConnections
        var closedCount = 0
        for conn in claudeConns {
            let escaped = conn.id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? conn.id
            if (try? await performRequest(endpoint: endpoint, method: "DELETE", path: "/connections/\(escaped)")) != nil {
                closedCount += 1
            }
        }
        return closedCount
    }

    private func resolveEndpoint(config: ProtectionConfig) async -> ClashEndpoint? {
        if !config.clashUnixSocketPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let path = config.clashUnixSocketPath.trimmingCharacters(in: .whitespacesAndNewlines)
            if FileManager.default.fileExists(atPath: path) {
                return .unixSocket(path)
            }
        }

        if let cached = cachedEndpoint {
            switch cached {
            case .unixSocket(let path):
                if FileManager.default.fileExists(atPath: path) {
                    return cached
                }
                cachedEndpoint = nil
            case .http:
                return cached
            }
        }

        if !config.clashAutoDiscover {
            let url = config.clashControllerURL.trimmingCharacters(in: .whitespacesAndNewlines)
            return url.isEmpty ? nil : .http(baseURL: url, secret: config.clashSecret)
        }

        // 1. Discover active Unix domain sockets (Clash Party / Mihomo Party / Clash Verge Rev)
        for sockPath in await discoverUnixSockets() {
            let ep = ClashEndpoint.unixSocket(sockPath)
            if (try? await performRequest(endpoint: ep, method: "GET", path: "/configs")) != nil {
                cachedEndpoint = ep
                return ep
            }
        }

        // 2. Try user-configured HTTP URL first, then common Clash HTTP controller ports
        var httpCandidates: [(String, String)] = []
        let configuredURL = config.clashControllerURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !configuredURL.isEmpty {
            httpCandidates.append((configuredURL, config.clashSecret))
        }
        for common in ["http://127.0.0.1:9090", "http://127.0.0.1:9097", "http://127.0.0.1:9091"] {
            if !httpCandidates.contains(where: { $0.0 == common }) {
                httpCandidates.append((common, config.clashSecret))
            }
        }

        for (url, secret) in httpCandidates {
            let ep = ClashEndpoint.http(baseURL: url, secret: secret)
            if (try? await performRequest(endpoint: ep, method: "GET", path: "/configs")) != nil {
                cachedEndpoint = ep
                return ep
            }
        }

        return nil
    }

    private func discoverUnixSockets() async -> [String] {
        var candidates: [String] = []

        // Check running mihomo/clash process command lines for -ext-ctl-unix
        let pgrep = await ShellRunner.run(executable: "/usr/bin/pgrep", arguments: ["-fl", "mihomo|clash"], timeoutSeconds: 1.5)
        if pgrep.succeeded {
            for line in pgrep.stdout.split(separator: "\n") {
                let parts = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
                if let idx = parts.firstIndex(of: "-ext-ctl-unix"), idx + 1 < parts.count {
                    let path = parts[idx + 1]
                    if FileManager.default.fileExists(atPath: path) && !candidates.contains(path) {
                        candidates.append(path)
                    }
                }
            }
        }

        // Scan /tmp and /tmp/verge for standard sockets, newest first
        let fm = FileManager.default
        let searchDirs = ["/tmp", "/tmp/verge"]
        for dir in searchDirs {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            let matching = items.filter {
                $0.hasSuffix(".sock") && (
                    $0.contains("mihomo") || $0.contains("clash") || $0.contains("verge") || $0.contains("flclash")
                )
            }
            let sorted = matching
                .map { (dir as NSString).appendingPathComponent($0) }
                .sorted { lhs, rhs in
                    let lDate = (try? fm.attributesOfItem(atPath: lhs)[.modificationDate] as? Date) ?? .distantPast
                    let rDate = (try? fm.attributesOfItem(atPath: rhs)[.modificationDate] as? Date) ?? .distantPast
                    return lDate > rDate
                }
            for path in sorted where !candidates.contains(path) {
                candidates.append(path)
            }
        }
        return candidates
    }

    private func performRequest(endpoint: ClashEndpoint, method: String, path: String) async throws -> Data {
        switch endpoint {
        case .unixSocket(let socketPath):
            let response = try await UnixSocketHTTPClient.request(
                socketPath: socketPath,
                method: method,
                path: path,
                secret: nil,
                timeoutSeconds: 2.0
            )
            guard (200..<300).contains(response.statusCode) else {
                throw NSError(domain: "ClashController", code: response.statusCode, userInfo: [
                    NSLocalizedDescriptionKey: "Clash Unix Socket 返回 HTTP \(response.statusCode)"
                ])
            }
            return response.body

        case .http(let baseURL, let secret):
            let trimmed = baseURL.hasSuffix("/") ? String(baseURL.dropLast()) : baseURL
            guard let url = URL(string: trimmed + path) else {
                throw NSError(domain: "ClashController", code: -1, userInfo: [
                    NSLocalizedDescriptionKey: "无效的 Clash 控制器 URL: \(baseURL)"
                ])
            }
            var req = URLRequest(url: url, timeoutInterval: 2.0)
            req.httpMethod = method
            if !secret.isEmpty {
                req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
            }
            let cfg = URLSessionConfiguration.ephemeral
            cfg.connectionProxyDictionary = [:]
            cfg.timeoutIntervalForRequest = 2.0
            let session = URLSession(configuration: cfg)
            defer { session.invalidateAndCancel() }
            let (data, resp) = try await session.data(for: req)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(code) else {
                throw NSError(domain: "ClashController", code: code, userInfo: [
                    NSLocalizedDescriptionKey: "Clash API 返回 HTTP \(code)"
                ])
            }
            return data
        }
    }

    // MARK: - Pure JSON Parsers (Unit-testable)

    public static func parseControllerSnapshot(
        endpointDescription: String,
        configsData: Data,
        proxiesData: Data?,
        connectionsData: Data?,
        preferredGroupNames: [String]
    ) -> ClashControllerStatus {
        var status = ClashControllerStatus(isConnected: true, endpointDescription: endpointDescription)

        if let json = try? JSONSerialization.jsonObject(with: configsData) as? [String: Any] {
            status.mode = (json["mode"] as? String)?.lowercased()
            if let mp = json["mixed-port"] as? Int, mp > 0 {
                status.mixedPort = mp
            } else if let p = json["port"] as? Int, p > 0 {
                status.mixedPort = p
            } else if let sp = json["socks-port"] as? Int, sp > 0 {
                status.mixedPort = sp
            }
            if let tun = json["tun"] as? [String: Any] {
                status.tunEnabled = (tun["enable"] as? Bool) ?? false
                status.tunDevice = tun["device"] as? String
            }
        }

        if let proxiesData,
           let root = try? JSONSerialization.jsonObject(with: proxiesData) as? [String: Any],
           let proxies = root["proxies"] as? [String: [String: Any]] {
            if let match = resolveClaudeProxyGroup(proxies: proxies, preferredNames: preferredGroupNames) {
                status.activeClaudeGroup = match.group
                status.activeClaudeNode = match.leafNode
            }
        }

        if let connectionsData {
            let parsed = parseClaudeConnections(from: connectionsData)
            status.totalActiveConnections = parsed.totalCount
            status.activeClaudeConnections = parsed.claudeConnections
        }

        return status
    }

    public static func resolveClaudeProxyGroup(
        proxies: [String: [String: Any]],
        preferredNames: [String]
    ) -> (group: String, leafNode: String)? {
        let groupKeys = proxies.keys.filter { key in
            guard let item = proxies[key], let now = item["now"] as? String, !now.isEmpty else { return false }
            let upper = key.uppercased()
            return upper != "GLOBAL"
        }

        var chosenGroup: String?
        // First pass: exact case-insensitive match in preference order
        for pref in preferredNames {
            if let exact = groupKeys.first(where: { $0.caseInsensitiveCompare(pref) == .orderedSame }) {
                chosenGroup = exact
                break
            }
        }
        // Second pass: substring match in preference order
        if chosenGroup == nil {
            for pref in preferredNames {
                if let sub = groupKeys.first(where: { $0.localizedCaseInsensitiveContains(pref) }) {
                    chosenGroup = sub
                    break
                }
            }
        }
        // Fallback: GLOBAL
        if chosenGroup == nil, let globalNow = proxies["GLOBAL"]?["now"] as? String, !globalNow.isEmpty {
            chosenGroup = "GLOBAL"
        }

        guard let group = chosenGroup else { return nil }

        // Follow nested selector chain up to 8 hops to reach leaf node
        var current = group
        var visited = Set<String>()
        while !visited.contains(current), visited.count < 8 {
            visited.insert(current)
            guard let next = proxies[current]?["now"] as? String, !next.isEmpty else { break }
            current = next
        }
        return (group: group, leafNode: current)
    }

    public static func parseClaudeConnections(from data: Data) -> (totalCount: Int, claudeConnections: [ClashClaudeConnection]) {
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let list = root["connections"] as? [[String: Any]] else {
            return (0, [])
        }

        let claudeKeywords = ["claude.ai", "anthropic.com", "claudeusercontent.com", "claude.com"]
        var matched: [ClashClaudeConnection] = []

        for item in list {
            guard let id = item["id"] as? String,
                  let meta = item["metadata"] as? [String: Any] else { continue }
            let host = (meta["host"] as? String ?? meta["destinationIP"] as? String ?? "").lowercased()
            guard claudeKeywords.contains(where: { host == $0 || host.hasSuffix(".\($0)") || host.contains($0) }) else {
                continue
            }
            let chains = (item["chains"] as? [String]) ?? []
            let rule = (item["rule"] as? String) ?? ""
            let rulePayload = (item["rulePayload"] as? String) ?? ""
            let network = (meta["network"] as? String) ?? "tcp"
            matched.append(ClashClaudeConnection(
                id: id,
                host: host,
                chains: chains,
                rule: rule,
                rulePayload: rulePayload,
                network: network
            ))
        }
        return (list.count, matched)
    }
}
