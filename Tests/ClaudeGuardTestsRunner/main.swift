import Foundation
import ClaudeGuardCore

@main
struct ClaudeGuardTestsRunner {
    static func main() async {
        var passed = 0
        var failed = 0

        func run(_ name: String, _ body: () throws -> Void) {
            do {
                try body()
                passed += 1
                print("  [PASS] \(name)")
            } catch {
                failed += 1
                print("  [FAIL] \(name): \(error)")
            }
        }

        func expect(_ condition: Bool, _ message: String = "Assertion failed", file: String = #file, line: Int = #line) throws {
            if !condition {
                throw NSError(domain: "TestFailure", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(message) (\(file):\(line))"])
            }
        }

        func makeHealthySnapshot() -> NetworkSnapshot {
            var snap = NetworkSnapshot()
            snap.systemProxy = SystemProxyStatus(
                httpEnabled: true, httpHost: "127.0.0.1", httpPort: 7890,
                httpsEnabled: true, httpsHost: "127.0.0.1", httpsPort: 7890,
                socksEnabled: true, socksHost: "127.0.0.1", socksPort: 7890,
                exceptionsList: ["127.0.0.1", "localhost", "*.local"]
            )
            snap.proxyPortReachable = true
            snap.activeProxyPortUsed = 7890
            snap.clashStatus = ClashControllerStatus(
                isConnected: true,
                endpointDescription: "Unix Socket (mihomo-party.sock)",
                mode: "rule",
                tunEnabled: false,
                mixedPort: 7890,
                activeClaudeGroup: "Claude",
                activeClaudeNode: "Milan-Node · 直连 SSH",
                activeClaudeConnections: [
                    ClashClaudeConnection(id: "c1", host: "claude.ai", chains: ["Milan-Node · 直连 SSH", "Milan-Node"], rule: "DomainSuffix")
                ],
                totalActiveConnections: 12
            )
            snap.claudeTrace = ClaudeTraceResult(
                reachable: true,
                exitIP: "198.51.100.10",
                countryCode: "IT",
                colo: "FCO",
                tlsVersion: "TLSv1.3",
                warpStatus: "off",
                latencyMs: 145
            )
            snap.apiHealth = AnthropicAPIHealth(reachable: true, statusCode: 405, latencyMs: 160, isGeoBlocked: false)
            snap.directIP = "203.0.113.22"
            snap.directCountryCode = "CN"
            snap.dnsInspection = DNSInspectionResult(
                claudeResolvedIPs: ["160.79.104.10", "2607:6bc0::10"],
                apiResolvedIPs: ["160.79.104.10"],
                detail: "正常"
            )
            return snap
        }

        print("=== Running ClaudeGuard Core Unit Tests ===")

        run("Healthy proxy snapshot passes all rules") {
            let cfg = ProtectionConfig()
            let snap = makeHealthySnapshot()
            let baseline = RiskBaseline(previousSafeExitIP: "198.51.100.10", previousSafeCountry: "IT", lastKnownDirectIP: "203.0.113.22")
            let assessment = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: baseline)
            try expect(assessment.isHealthy, "Expected healthy, got \(assessment.findings)")
            try expect(!assessment.hasCriticalTrip)
            try expect(!assessment.hasSoftTrip)
        }

        run("Proxy and TUN offline triggers immediate critical trip") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.systemProxy = SystemProxyStatus()
            snap.tunStatus = TunInterfaceStatus()
            snap.proxyPortReachable = false
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .proxyOffline })
        }

        run("High-risk blocked country (HK/CN) triggers 0-latency critical trip") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.claudeTrace.countryCode = "HK"
            snap.claudeTrace.exitIP = "45.12.33.44"
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .blockedCountry && $0.severity == .criticalTrip })
        }

        run("Direct IP leak triggers critical trip") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.directIP = "198.51.100.10"
            snap.claudeTrace.exitIP = "198.51.100.10"
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .directIPLeak })
        }

        run("Clash DIRECT mode & active DIRECT chain trigger critical trip") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.clashStatus.mode = "direct"
            snap.clashStatus.activeClaudeConnections = [
                ClashClaudeConnection(id: "c2", host: "api.anthropic.com", chains: ["DIRECT"], rule: "Match")
            ]
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .clashDirectMode })
            try expect(res.findings.contains { $0.category == .clashChainDirect })
        }

        run("Blocked node keyword word-boundary avoids false positives") {
            let keywords = ["香港", "HK", "CN", "中国"]
            try expect(RiskEvaluator.findBlockedKeyword(in: ["Milan-Node · 直连 SSH", "Check-US", "Techno-JP"], keywords: keywords) == nil)
            try expect(RiskEvaluator.findBlockedKeyword(in: ["HK-IEPL-01"], keywords: keywords)?.keyword == "HK")
            try expect(RiskEvaluator.findBlockedKeyword(in: ["专线-香港-BGP"], keywords: keywords)?.keyword == "香港")
            try expect(RiskEvaluator.findBlockedKeyword(in: ["CN-Shanghai"], keywords: keywords)?.keyword == "CN")
        }

        run("Country cross-region jump and locked IP drift trigger critical trip") {
            var cfg = ProtectionConfig()
            cfg.checkExitCountryChanged = true
            cfg.lockedExitIP = "198.51.100.10"
            var snap = makeHealthySnapshot()
            snap.claudeTrace.countryCode = "JP"
            snap.claudeTrace.exitIP = "192.0.2.9"
            let baseline = RiskBaseline(previousSafeExitIP: "198.51.100.10", previousSafeCountry: "IT")
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: baseline)
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .exitIPChanged })
            try expect(res.findings.contains { $0.category == .exitCountryChanged })
        }

        run("Physical interface IPv6 leak detection") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.tunStatus.hasPublicIPv6OnPhysicalInterface = true
            snap.tunStatus.physicalIPv6Addresses = ["240e:390:1234::5"]
            snap.claudeTrace.exitIP = "240e:390:1234::5"
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .ipv6Leak })
        }

        run("Proxy bypass list containing Claude triggers critical trip") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.systemProxy.exceptionsList.append("*.claude.ai")
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .proxyBypassList })
        }

        run("Anthropic API HTTP 403 triggers critical trip") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.apiHealth = AnthropicAPIHealth(reachable: false, statusCode: 403, latencyMs: 90, isGeoBlocked: true)
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.hasCriticalTrip)
            try expect(res.findings.contains { $0.category == .anthropicGeoBlocked })
        }

        run("Disabled rule toggles suppress alerts cleanly") {
            var cfg = ProtectionConfig()
            cfg.checkBlockedCountries = false
            cfg.checkAllowedCountryWhitelist = false
            cfg.checkExitCountryChanged = false
            var snap = makeHealthySnapshot()
            snap.claudeTrace.countryCode = "HK"
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline(previousSafeCountry: "IT"))
            try expect(res.isHealthy)
        }

        run("Cloudflare trace field parser") {
            let sample = "fl=126f91\nh=claude.ai\nip=198.51.100.10\ncolo=FCO\nloc=IT\ntls=TLSv1.3\nwarp=off\n"
            let fields = NetworkProbeEngine.parseCloudflareTraceFields(sample)
            try expect(fields["ip"] == "198.51.100.10")
            try expect(fields["loc"] == "IT")
            try expect(fields["colo"] == "FCO")
        }

        run("DNS classifier distinguishes official IPs, Fake-IP, blackhole, and pollution") {
            let normal = NetworkProbeEngine.classifyDNSResolution(claudeIPs: ["160.79.104.10"], apiIPs: ["2607:6bc0::10"])
            try expect(!normal.isSuspectedPollution && !normal.isBlackholed)
            let fakeIP = NetworkProbeEngine.classifyDNSResolution(claudeIPs: ["198.18.0.42"], apiIPs: ["198.18.0.43"])
            try expect(fakeIP.isFakeIP && !fakeIP.isSuspectedPollution)
            let blackhole = NetworkProbeEngine.classifyDNSResolution(claudeIPs: ["0.0.0.0", "::"], apiIPs: ["0.0.0.0"])
            try expect(blackhole.isBlackholed && !blackhole.isSuspectedPollution)
            let polluted = NetworkProbeEngine.classifyDNSResolution(claudeIPs: ["31.13.66.1"], apiIPs: ["160.79.104.10"])
            try expect(polluted.isSuspectedPollution)
        }

        run("Clash snapshot parser resolves nested selector groups & Claude connections") {
            let configsJSON = #"{"mode":"rule","mixed-port":7890,"tun":{"enable":true,"device":"utun1500"}}"#.data(using: .utf8)!
            let proxiesJSON = #"{"proxies":{"Claude":{"now":"US-Group"},"US-Group":{"now":"US-Home-01"},"US-Home-01":{"type":"Shadowsocks"}}}"#.data(using: .utf8)!
            let connsJSON = #"{"connections":[{"id":"1","chains":["US-Home-01","Claude"],"rule":"DomainSuffix","metadata":{"host":"claude.ai","network":"tcp"}},{"id":"2","chains":["DIRECT"],"rule":"Match","metadata":{"host":"apple.com","network":"tcp"}}]}"#.data(using: .utf8)!
            let parsed = ClashControllerClient.parseControllerSnapshot(
                endpointDescription: "Unix Socket",
                configsData: configsJSON,
                proxiesData: proxiesJSON,
                connectionsData: connsJSON,
                preferredGroupNames: ["Claude", "AI", "PROXY"]
            )
            try expect(parsed.isConnected && parsed.mode == "rule" && parsed.activeClaudeNode == "US-Home-01" && parsed.activeClaudeConnections.count == 1)
        }

        run("Unix socket HTTP parser handles chunked transfer encoding") {
            let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"mode\":\"rule\"}\n\r\n0\r\n\r\n".data(using: .utf8)!
            let resp = try UnixSocketHTTPClient.parseHTTPResponse(raw)
            try expect(resp.statusCode == 200)
            try expect(String(data: resp.body, encoding: .utf8) == "{\"mode\":\"rule\"}\n")
        }

        run("Firewall validators reject shell injection payloads") {
            try expect(FirewallController.isValidIPOrCIDR("160.79.104.0/23"))
            try expect(FirewallController.isValidIPOrCIDR("2607:6bc0::/48"))
            try expect(!FirewallController.isValidIPOrCIDR("160.79.104.10; rm -rf /"))
            try expect(!FirewallController.isValidIPOrCIDR("160.79.104.0/1"))
            try expect(FirewallController.isValidHostname("claude.ai"))
            try expect(!FirewallController.isValidHostname("claude.ai; reboot"))
            try expect(!FirewallController.isValidHostname("localhost"))
        }

        run("Claude process matcher excludes ClaudeGuard and unrelated processes") {
            let samplePS = """
              100 S /Applications/Claude.app/Contents/MacOS/Claude
              101 T /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=utility
              200 S /Users/test/Desktop/ClaudeGuard.app/Contents/MacOS/ClaudeGuard
              300 S /Applications/Clash Party.app/Contents/Resources/sidecar/mihomo
            """
            let matched = ClaudeProcessController.parseClaudeProcesses(psOutput: samplePS, excludingPID: 999)
            try expect(matched.map(\.pid) == [100, 101])
        }

        run("Netstat TUN parser and IPv6 classifier") {
            let sampleNetstat = """
            Destination        Gateway            Flags               Netif Expire
            default            192.168.1.1        UGScg                 en1
            0/1                utun1500           UGSc                  utun1500
            128.0/1            utun1500           UGSc                  utun1500
            198.18.0/15        utun1500           UGSc                  utun1500
            """
            let route = TunInterfaceMonitor.parseNetstatIPv4(sampleNetstat)
            try expect(route.defaultInterface == "en1" && route.hasSplitDefault && route.hasFakeIPRoute)
            try expect(TunInterfaceMonitor.isGlobalUnicastIPv6("240e:390:1234::1"))
            try expect(!TunInterfaceMonitor.isGlobalUnicastIPv6("fe80::1"))
        }

        run("ProtectionConfig JSON persistence round-trip") {
            var cfg = ProtectionConfig()
            cfg.pollIntervalSeconds = 7.0
            cfg.lockedExitIP = "198.51.100.10"
            cfg.claudeProcessAction = .terminate
            cfg.allowedCountries = ["US", "IT"]
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("claudeguard-cfg-\(UUID().uuidString).json")
            defer { try? FileManager.default.removeItem(at: tmp) }
            try cfg.save(to: tmp)
            let loaded = ProtectionConfig.load(from: tmp)
            try expect(loaded == cfg)
        }

        run("Direct IP response parser handles plain IPv4 and JSON IPv6") {
            try expect(NetworkProbeEngine.parseDirectIPResponse("203.0.113.42\n") == "203.0.113.42")
            try expect(NetworkProbeEngine.parseDirectIPResponse(#"{"ip":"2001:db8:85a3::1"}"#) == "2001:db8:85a3::1")
            try expect(NetworkProbeEngine.parseDirectIPResponse("<html>blocked</html>") == nil)
        }

        run("Recovery neutral canary probe does not false-block on cross-group country drift") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.claudeTrace.sourceEndpoint = "cloudflare.com/cdn-cgi/trace (恢复探测)"
            snap.claudeTrace.countryCode = "US"
            snap.claudeTrace.exitIP = "192.0.2.55"
            let baseline = RiskBaseline(previousSafeExitIP: "198.51.100.10", previousSafeCountry: "IT")
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: baseline)
            try expect(res.isHealthy, "Neutral canary in allowed country US should allow recovery, got \(res.findings)")
            try expect(res.findings.contains { $0.category == .exitCountryChanged && $0.severity == .warning })
        }

        run("Legacy ProtectionConfig JSON decodes cleanly with new 5-minute recovery defaults") {
            let legacyJSON = #"{"monitoringEnabled":true,"pollIntervalSeconds":4.0,"recoveryPolicy":"manual"}"#.data(using: .utf8)!
            let decoded = try JSONDecoder().decode(ProtectionConfig.self, from: legacyJSON)
            try expect(decoded.recoveryPolicy == .manualConfirm)
            try expect(decoded.protectedRecheckIntervalMinutes == 5.0)
            try expect(decoded.probeTimeoutSeconds == 10.0)
            try expect(decoded.tripOnProbeTimeout == false)

            let fresh = ProtectionConfig()
            try expect(fresh.recoveryPolicy == .autoCheckEveryInterval)
            try expect(fresh.protectedRecheckIntervalMinutes == 5.0)
            try expect(fresh.tripOnProbeTimeout == false)
        }

        run("Probe timeout while proxy & Clash are online warns without freezing by default") {
            var cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.claudeTrace = ClaudeTraceResult(reachable: false, errorMessage: "The request timed out.")
            let warnOnly = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(warnOnly.isHealthy, "Default tripOnProbeTimeout=false should not trip when proxy & Clash are healthy")
            try expect(warnOnly.findings.contains { $0.category == .claudeUnreachable && $0.severity == .warning })

            cfg.tripOnProbeTimeout = true
            let strictTrip = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(!strictTrip.isHealthy && strictTrip.hasSoftTrip)
        }

        run("Generic Clash group on HK does not false-trip when Claude uses its own rule") {
            let cfg = ProtectionConfig()
            var snap = makeHealthySnapshot()
            snap.clashStatus.activeClaudeGroup = "🚀 节点选择"
            snap.clashStatus.activeClaudeNode = "🇭🇰 香港 01"
            snap.clashStatus.activeClaudeConnections = []
            let res = RiskEvaluator.evaluate(snapshot: snap, config: cfg, baseline: RiskBaseline())
            try expect(res.isHealthy, "Generic PROXY group on HK should not false-trip when Claude trace is IT")
        }

        print("\n=== Live Local Smoke Diagnostic (Read-Only) ===")
        let liveProxy = SystemProxyMonitor.readCurrentProxyStatus()
        let clashClient = ClashControllerClient()
        let cfg = ProtectionConfig()
        let liveClash = await clashClient.inspect(config: cfg)
        let liveTun = await TunInterfaceMonitor.inspect(clashTunReported: liveClash.tunEnabled)
        let probeEngine = NetworkProbeEngine()
        let liveSnap = await probeEngine.runFullProbe(
            config: cfg,
            systemProxy: liveProxy,
            tunStatus: liveTun,
            clashStatus: liveClash,
            isCurrentlyProtected: false
        )
        let liveProc = await ClaudeProcessController.inspectStatus()
        let liveAssessment = RiskEvaluator.evaluate(snapshot: liveSnap, config: cfg, baseline: RiskBaseline())

        print("  System Proxy: \(liveProxy.summaryText)")
        print("  TUN Status:   \(liveTun.summaryText) (default=\(liveTun.defaultRouteInterface ?? "-"))")
        print("  Clash API:    connected=\(liveClash.isConnected), endpoint=\(liveClash.endpointDescription), mode=\(liveClash.mode ?? "-"), node=\(liveClash.effectiveNodeName ?? "-"), claudeConns=\(liveClash.activeClaudeConnections.count)")
        print("  Claude Trace: reachable=\(liveSnap.claudeTrace.reachable), IP=\(liveSnap.effectiveExitIP ?? "-"), country=\(liveSnap.effectiveCountryCode ?? "-"), colo=\(liveSnap.claudeTrace.colo ?? "-"), rtt=\(liveSnap.claudeTrace.latencyMs.map { "\($0)ms" } ?? "-")")
        print("  API Health:   reachable=\(liveSnap.apiHealth.reachable), status=\(liveSnap.apiHealth.statusCode.map(String.init) ?? "-")")
        print("  Direct IP:    \(liveSnap.directIP ?? "-") | Direct IPv6: \(liveSnap.directIPv6 ?? "-")")
        print("  DNS Check:    \(liveSnap.dnsInspection.detail)")
        print("  Claude Proc:  \(liveProc.summaryText)")
        print("  Assessment:   healthy=\(liveAssessment.isHealthy), summary=\(liveAssessment.summary)")

        print("\n=== Test Summary: \(passed) passed, \(failed) failed ===")
        if failed > 0 { exit(1) }
    }
}
