import Foundation

public struct FirewallRuntimeStatus: Equatable, Sendable {
    public var helperInstalled: Bool = false
    public var sudoersInstalled: Bool = false
    public var pfAnchorActive: Bool = false
    public var hostsBlackholeActive: Bool = false
    public var blockedIPCount: Int = 0
    public var lastError: String?

    public init(
        helperInstalled: Bool = false,
        sudoersInstalled: Bool = false,
        pfAnchorActive: Bool = false,
        hostsBlackholeActive: Bool = false,
        blockedIPCount: Int = 0,
        lastError: String? = nil
    ) {
        self.helperInstalled = helperInstalled
        self.sudoersInstalled = sudoersInstalled
        self.pfAnchorActive = pfAnchorActive
        self.hostsBlackholeActive = hostsBlackholeActive
        self.blockedIPCount = blockedIPCount
        self.lastError = lastError
    }

    public var isReadyForZeroPromptKillSwitch: Bool {
        helperInstalled && sudoersInstalled
    }

    public var isAnyBlockActive: Bool {
        pfAnchorActive || hostsBlackholeActive
    }
}

public actor FirewallController {
    public static let helperPath = "/usr/local/libexec/claudeguard-pf-helper"
    public static let sudoersPath = "/etc/sudoers.d/claudeguard"
    public static let anchorName = "com.claudeguard"
    public static let anchorFilePath = "/etc/pf.anchors/com.claudeguard"

    private var cachedDynamicIPs: Set<String> = []

    public init() {}

    // MARK: - Validation Helpers (Unit-testable & Injection-proof)

    public static func isValidIPOrCIDR(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64 else { return false }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return false }

        let ipPart = String(parts[0])
        var in4 = in_addr()
        var in6 = in6_addr()
        let isV4 = inet_pton(AF_INET, ipPart, &in4) == 1
        let isV6 = !isV4 && (inet_pton(AF_INET6, ipPart, &in6) == 1)
        guard isV4 || isV6 else { return false }

        if parts.count == 2 {
            guard let prefix = Int(parts[1]) else { return false }
            if isV4 { return prefix >= 8 && prefix <= 32 }
            if isV6 { return prefix >= 16 && prefix <= 128 }
        }
        return true
    }

    public static func isValidHostname(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty, trimmed.count <= 253, trimmed.contains(".") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
        guard trimmed.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return false }
        return !trimmed.hasPrefix("-") && !trimmed.hasSuffix("-") && !trimmed.hasPrefix(".") && !trimmed.hasSuffix(".")
    }

    public func cacheResolvedDomainIPs(domains: [String]) async {
        var discovered: Set<String> = []
        for domain in domains {
            let ips = await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    continuation.resume(returning: NetworkProbeEngine.resolveHostSync(domain))
                }
            }
            for ip in ips {
                // Do not cache localhost/blackhole/unroutable addresses into PF block list
                if ip == "0.0.0.0" || ip == "::" || ip == "127.0.0.1" || ip == "::1" { continue }
                if Self.isValidIPOrCIDR(ip) {
                    discovered.insert(ip)
                }
            }
        }
        if !discovered.isEmpty {
            cachedDynamicIPs.formUnion(discovered)
            if cachedDynamicIPs.count > 256 {
                cachedDynamicIPs = Set(discovered)
            }
        }
    }

    public func currentBlockTargets(config: ProtectionConfig) -> (ips: [String], domains: [String]) {
        var ipSet = Set<String>()
        for cidr in config.protectedCIDRs where Self.isValidIPOrCIDR(cidr) {
            ipSet.insert(cidr)
        }
        for ip in cachedDynamicIPs where Self.isValidIPOrCIDR(ip) {
            ipSet.insert(ip)
        }
        let domains = config.protectedDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { Self.isValidHostname($0) }
        return (Array(ipSet).sorted(), Array(Set(domains)).sorted())
    }

    // MARK: - Status Check

    public func inspectStatus() async -> FirewallRuntimeStatus {
        let fm = FileManager.default
        let helperExists = fm.isExecutableFile(atPath: Self.helperPath)

        // Check if non-interactive sudo works for our helper (proves sudoers is installed & valid)
        var sudoWorks = false
        var pfActive = false
        var hostsActive = false
        var blockedCount = 0
        var lastError: String? = nil

        if helperExists {
            let res = await ShellRunner.run(
                executable: "/usr/bin/sudo",
                arguments: ["-n", Self.helperPath, "status"],
                timeoutSeconds: 3.0
            )
            if res.succeeded {
                sudoWorks = true
                for line in res.stdout.split(separator: "\n") {
                    let kv = line.split(separator: "=", maxSplits: 1)
                    guard kv.count == 2 else { continue }
                    let k = String(kv[0]).trimmingCharacters(in: .whitespaces)
                    let v = String(kv[1]).trimmingCharacters(in: .whitespaces)
                    switch k {
                    case "pf_anchor_active": pfActive = (v == "1")
                    case "hosts_active": hostsActive = (v == "1")
                    case "blocked_ip_count": blockedCount = Int(v) ?? 0
                    default: break
                    }
                }
            } else {
                lastError = "防火墙守护组件尚未完成免密授权"
            }
        } else {
            // Even without helper, inspect /etc/hosts passively
            if let hosts = try? String(contentsOfFile: "/etc/hosts", encoding: .utf8),
               hosts.contains("# BEGIN CLAUDEGUARD BLOCK") {
                hostsActive = true
            }
        }

        return FirewallRuntimeStatus(
            helperInstalled: helperExists,
            sudoersInstalled: sudoWorks,
            pfAnchorActive: pfActive,
            hostsBlackholeActive: hostsActive,
            blockedIPCount: blockedCount,
            lastError: lastError
        )
    }

    // MARK: - Enable / Disable Protection (Zero-Prompt Millisecond Execution)

    public func enableBlock(config: ProtectionConfig) async -> (success: Bool, message: String) {
        guard config.enablePFFirewallBlock || config.enableHostsBlackhole else {
            return (true, "未启用防火墙/Hosts 阻断选项")
        }

        let mode: String
        if config.enablePFFirewallBlock && config.enableHostsBlackhole {
            mode = "both"
        } else if config.enablePFFirewallBlock {
            mode = "pf_only"
        } else {
            mode = "hosts_only"
        }

        let targets = currentBlockTargets(config: config)
        let tempDir = FileManager.default.temporaryDirectory
        let ipFile = tempDir.appendingPathComponent("claudeguard-ips-\(UUID().uuidString).txt")
        let domainFile = tempDir.appendingPathComponent("claudeguard-domains-\(UUID().uuidString).txt")

        do {
            try targets.ips.joined(separator: "\n").write(to: ipFile, atomically: true, encoding: .utf8)
            try targets.domains.joined(separator: "\n").write(to: domainFile, atomically: true, encoding: .utf8)
        } catch {
            return (false, "写入临时阻断列表失败: \(error.localizedDescription)")
        }
        defer {
            try? FileManager.default.removeItem(at: ipFile)
            try? FileManager.default.removeItem(at: domainFile)
        }

        let res = await ShellRunner.run(
            executable: "/usr/bin/sudo",
            arguments: ["-n", Self.helperPath, "enable", mode, ipFile.path, domainFile.path],
            timeoutSeconds: 6.0
        )

        if res.succeeded {
            return (true, "已启用系统级断网保护（mode=\(mode)，拦截 \(targets.ips.count) 个 IP/网段、\(targets.domains.count) 个域名并掐断现存连接）")
        } else {
            let errText = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return (false, "防火墙未就绪或执行失败：\(errText.isEmpty ? "请先在「系统与防火墙」页一键安装守护组件" : errText)")
        }
    }

    public func disableBlock() async -> (success: Bool, message: String) {
        guard FileManager.default.isExecutableFile(atPath: Self.helperPath) else {
            return (true, "防火墙守护组件未安装，无需清理")
        }
        let res = await ShellRunner.run(
            executable: "/usr/bin/sudo",
            arguments: ["-n", Self.helperPath, "disable"],
            timeoutSeconds: 6.0
        )
        if res.succeeded {
            return (true, "已清除 pf 防火墙规则与 Hosts 黑洞并刷新 DNS 缓存")
        } else {
            let errText = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return (false, "解除防火墙规则失败：\(errText)")
        }
    }

    // MARK: - One-Click Admin Installation & Clean Uninstallation

    public func installHelperWithAdminPrompt() async -> (success: Bool, message: String) {
        let tempDir = FileManager.default.temporaryDirectory
        let stagedHelper = tempDir.appendingPathComponent("claudeguard-pf-helper-\(UUID().uuidString).sh")
        let stagedInstall = tempDir.appendingPathComponent("claudeguard-install-\(UUID().uuidString).sh")

        let installScript = """
        #!/bin/bash
        set -euo pipefail
        mkdir -p /usr/local/libexec /etc/pf.anchors /etc/sudoers.d
        cp "\(stagedHelper.path)" "\(Self.helperPath)"
        chown root:wheel "\(Self.helperPath)"
        chmod 0755 "\(Self.helperPath)"

        touch "\(Self.anchorFilePath)"
        chown root:wheel "\(Self.anchorFilePath)"
        chmod 0644 "\(Self.anchorFilePath)"

        # Register anchor cleanly in /etc/pf.conf once (with backup)
        if ! grep -q "# BEGIN CLAUDEGUARD ANCHOR" /etc/pf.conf; then
          cp /etc/pf.conf /etc/pf.conf.claudeguard.bak
          cat << 'EOF' >> /etc/pf.conf

        # BEGIN CLAUDEGUARD ANCHOR
        anchor "com.claudeguard"
        load anchor "com.claudeguard" from "/etc/pf.anchors/com.claudeguard"
        # END CLAUDEGUARD ANCHOR
        EOF
          /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
        fi

        # Install strictly scoped sudoers entry (validated via visudo)
        TMP_SUDO=$(mktemp /tmp/claudeguard-sudoers.XXXXXX)
        cat << 'EOF' > "$TMP_SUDO"
        # Managed by ClaudeGuard: allows zero-prompt Claude kill switch ONLY via root-owned helper
        %admin ALL=(root) NOPASSWD: /usr/local/libexec/claudeguard-pf-helper status, /usr/local/libexec/claudeguard-pf-helper disable, /usr/local/libexec/claudeguard-pf-helper enable *
        EOF
        chmod 0440 "$TMP_SUDO"
        chown root:wheel "$TMP_SUDO"
        /usr/sbin/visudo -cf "$TMP_SUDO"
        mv "$TMP_SUDO" "\(Self.sudoersPath)"
        echo "OK"
        """

        do {
            try Self.helperScriptSource.write(to: stagedHelper, atomically: true, encoding: .utf8)
            try installScript.write(to: stagedInstall, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stagedInstall.path)
        } catch {
            return (false, "准备安装脚本失败：\(error.localizedDescription)")
        }

        defer {
            try? FileManager.default.removeItem(at: stagedHelper)
            try? FileManager.default.removeItem(at: stagedInstall)
        }

        let appleScript = "do shell script \"/bin/bash '\(stagedInstall.path)'\" with administrator privileges with prompt \"ClaudeGuard 需要一次性管理员授权以安装内核 pf 防火墙守护组件，实现毫秒级免密断网保护。\""
        let res = await ShellRunner.run(executable: "/usr/bin/osascript", arguments: ["-e", appleScript], timeoutSeconds: 60.0)

        if res.succeeded {
            return (true, "防火墙守护组件安装成功！现在触发断网保护将毫秒级静默生效，无需再次输入密码。")
        } else {
            let err = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            if err.contains("User canceled") || err.contains("-128") {
                return (false, "已取消管理员授权")
            }
            return (false, "安装失败：\(err)")
        }
    }

    public func uninstallHelperWithAdminPrompt() async -> (success: Bool, message: String) {
        let tempDir = FileManager.default.temporaryDirectory
        let stagedUninstall = tempDir.appendingPathComponent("claudeguard-uninstall-\(UUID().uuidString).sh")

        let uninstallScript = """
        #!/bin/bash
        set -euo pipefail
        if [ -x "\(Self.helperPath)" ]; then
          "\(Self.helperPath)" disable || true
        fi
        rm -f "\(Self.sudoersPath)" "\(Self.helperPath)" "\(Self.anchorFilePath)" /var/run/claudeguard.pf.token

        if grep -q "# BEGIN CLAUDEGUARD ANCHOR" /etc/pf.conf; then
          TMP_PF=$(mktemp /tmp/pf.conf.XXXXXX)
          awk '/# BEGIN CLAUDEGUARD ANCHOR/{skip=1;next}/# END CLAUDEGUARD ANCHOR/{skip=0;next}!skip' /etc/pf.conf > "$TMP_PF"
          mv "$TMP_PF" /etc/pf.conf
          chmod 0644 /etc/pf.conf
          chown root:wheel /etc/pf.conf
          /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
        fi
        echo "OK"
        """

        do {
            try uninstallScript.write(to: stagedUninstall, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stagedUninstall.path)
        } catch {
            return (false, "准备卸载脚本失败：\(error.localizedDescription)")
        }
        defer { try? FileManager.default.removeItem(at: stagedUninstall) }

        let appleScript = "do shell script \"/bin/bash '\(stagedUninstall.path)'\" with administrator privileges with prompt \"ClaudeGuard 需要管理员权限以彻底清除 pf 防火墙锚点、Hosts 规则与守护组件。\""
        let res = await ShellRunner.run(executable: "/usr/bin/osascript", arguments: ["-e", appleScript], timeoutSeconds: 60.0)

        if res.succeeded {
            return (true, "已彻底卸载 pf 防火墙守护组件并恢复系统配置。")
        } else {
            let err = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            if err.contains("User canceled") || err.contains("-128") {
                return (false, "已取消管理员授权")
            }
            return (false, "卸载失败：\(err)")
        }
    }

    // MARK: - Root-Owned Helper Script Source

    public static let helperScriptSource: String = #"""
#!/bin/bash
set -euo pipefail

ANCHOR_NAME="com.claudeguard"
ANCHOR_FILE="/etc/pf.anchors/com.claudeguard"
TOKEN_FILE="/var/run/claudeguard.pf.token"
HOSTS_FILE="/etc/hosts"
HOSTS_BEGIN="# BEGIN CLAUDEGUARD BLOCK"
HOSTS_END="# END CLAUDEGUARD BLOCK"

flush_dns() {
  /usr/bin/dscacheutil -flushcache >/dev/null 2>&1 || true
  /usr/bin/killall -HUP mDNSResponder >/dev/null 2>&1 || true
}

remove_hosts_block() {
  if grep -q "$HOSTS_BEGIN" "$HOSTS_FILE" 2>/dev/null; then
    TMP_HOSTS=$(mktemp /tmp/claudeguard-hosts.XXXXXX)
    awk -v b="$HOSTS_BEGIN" -v e="$HOSTS_END" '
      $0 == b { skip=1; next }
      $0 == e { skip=0; next }
      !skip { print }
    ' "$HOSTS_FILE" > "$TMP_HOSTS"
    cat "$TMP_HOSTS" > "$HOSTS_FILE"
    rm -f "$TMP_HOSTS"
    flush_dns
  fi
}

cmd_status() {
  local pf_active=0
  local blocked_count=0
  if /sbin/pfctl -a "$ANCHOR_NAME" -sr 2>/dev/null | grep -q "claudeguard_block"; then
    pf_active=1
    blocked_count=$(/sbin/pfctl -a "$ANCHOR_NAME" -t claudeguard_block -T show 2>/dev/null | wc -l | tr -d ' ')
  fi
  local hosts_active=0
  if grep -q "$HOSTS_BEGIN" "$HOSTS_FILE" 2>/dev/null; then
    hosts_active=1
  fi
  echo "pf_anchor_active=${pf_active}"
  echo "hosts_active=${hosts_active}"
  echo "blocked_ip_count=${blocked_count}"
}

cmd_disable() {
  /sbin/pfctl -a "$ANCHOR_NAME" -F all >/dev/null 2>&1 || true
  : > "$ANCHOR_FILE"
  if [ -f "$TOKEN_FILE" ]; then
    TOKEN=$(cat "$TOKEN_FILE" | tr -cd '0-9')
    if [ -n "$TOKEN" ]; then
      /sbin/pfctl -X "$TOKEN" >/dev/null 2>&1 || true
    fi
    rm -f "$TOKEN_FILE"
  fi
  remove_hosts_block
  echo "DISABLED"
}

cmd_enable() {
  local mode="${1:-both}"
  local ip_file="${2:-}"
  local domain_file="${3:-}"

  case "$mode" in
    pf_only|hosts_only|both) ;;
    *) echo "Invalid mode" >&2; exit 1 ;;
  esac

  if [ "$mode" = "pf_only" ] || [ "$mode" = "both" ]; then
    local valid_ips=()
    if [ -n "$ip_file" ] && [ -f "$ip_file" ]; then
      while IFS= read -r line; do
        line=$(echo "$line" | tr -d ' \r\t')
        if [[ "$line" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]]; then
          valid_ips+=("$line")
        fi
      done < "$ip_file"
    fi
    if [ ${#valid_ips[@]} -eq 0 ]; then
      valid_ips=("160.79.104.0/23" "2607:6bc0::/48")
    fi

    local joined_ips
    joined_ips=$(IFS=", "; echo "${valid_ips[*]}")

    cat << EOF > "$ANCHOR_FILE"
table <claudeguard_block> persist { ${joined_ips} }
block drop out quick proto { tcp, udp } to <claudeguard_block>
EOF

    # Ensure main pf.conf has anchor registered
    if ! /sbin/pfctl -s Anchors 2>/dev/null | grep -q "$ANCHOR_NAME"; then
      /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
    fi

    /sbin/pfctl -a "$ANCHOR_NAME" -f "$ANCHOR_FILE" >/dev/null 2>&1

    if [ ! -f "$TOKEN_FILE" ]; then
      PF_OUT=$(/sbin/pfctl -E 2>&1 || true)
      TOKEN=$(echo "$PF_OUT" | awk '/Token/{print $NF}' | tr -cd '0-9')
      if [ -n "$TOKEN" ]; then
        echo "$TOKEN" > "$TOKEN_FILE"
      fi
    fi

    # Instantly kill existing TCP/UDP states to all blocked Claude/Anthropic destinations
    for ip in "${valid_ips[@]}"; do
      if [[ "$ip" == *:* ]]; then
        /sbin/pfctl -k ::/0 -k "$ip" >/dev/null 2>&1 || true
      else
        /sbin/pfctl -k 0.0.0.0/0 -k "$ip" >/dev/null 2>&1 || true
      fi
      /sbin/pfctl -k "$ip" >/dev/null 2>&1 || true
    done
  fi

  if [ "$mode" = "hosts_only" ] || [ "$mode" = "both" ]; then
    remove_hosts_block
    local valid_domains=()
    if [ -n "$domain_file" ] && [ -f "$domain_file" ]; then
      while IFS= read -r d; do
        d=$(echo "$d" | tr -d ' \r\t' | tr '[:upper:]' '[:lower:]')
        if [[ "$d" =~ ^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$ ]]; then
          valid_domains+=("$d")
        fi
      done < "$domain_file"
    fi
    if [ ${#valid_domains[@]} -gt 0 ]; then
      {
        echo ""
        echo "$HOSTS_BEGIN"
        for d in "${valid_domains[@]}"; do
          echo "0.0.0.0 $d"
          echo ":: $d"
        done
        echo "$HOSTS_END"
      } >> "$HOSTS_FILE"
      flush_dns
    fi
  fi

  echo "ENABLED"
}

SUBCMD="${1:-}"
case "$SUBCMD" in
  status)
    cmd_status
    ;;
  disable)
    cmd_disable
    ;;
  enable)
    shift
    cmd_enable "$@"
    ;;
  *)
    echo "Unsupported command" >&2
    exit 1
    ;;
esac
"""#
}
