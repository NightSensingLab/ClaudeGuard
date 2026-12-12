import Foundation
import Darwin

public enum TunInterfaceMonitor {
    public static func inspect(clashTunReported: Bool = false) async -> TunInterfaceStatus {
        let ifaceInfo = inspectBSDInterfaces()
        let routeInfo = await inspectIPv4RoutingTable()

        return TunInterfaceStatus(
            activeUtunInterfaces: ifaceInfo.utunNames.sorted(),
            defaultRouteInterface: routeInfo.defaultInterface,
            hasSplitDefaultRoute: routeInfo.hasSplitDefault,
            hasClashFakeIPRoute: routeInfo.hasFakeIPRoute,
            clashTunReportedEnabled: clashTunReported,
            hasPublicIPv6OnPhysicalInterface: !ifaceInfo.physicalPublicIPv6.isEmpty,
            physicalIPv6Addresses: ifaceInfo.physicalPublicIPv6.sorted()
        )
    }

    private struct BSDInterfaceSnapshot {
        var utunNames: Set<String> = []
        var physicalPublicIPv6: Set<String> = []
    }

    private static func inspectBSDInterfaces() -> BSDInterfaceSnapshot {
        var result = BSDInterfaceSnapshot()
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return result
        }
        defer { freeifaddrs(firstAddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isRunning = (flags & IFF_RUNNING) != 0
            let name = String(cString: current.pointee.ifa_name)

            if isUp && isRunning, let addr = current.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if name.hasPrefix("utun") && (family == AF_INET || family == AF_INET6) {
                    if family == AF_INET {
                        if let ip = addressString(from: addr), !ip.hasPrefix("169.254.") {
                            result.utunNames.insert(name)
                        }
                    }
                } else if (name.hasPrefix("en") || name.hasPrefix("pdp_ip")) && family == AF_INET6 {
                    if let ip = addressString(from: addr), isGlobalUnicastIPv6(ip) {
                        result.physicalPublicIPv6.insert(ip)
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        return result
    }

    private static func addressString(from addr: UnsafePointer<sockaddr>) -> String? {
        var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let len: socklen_t = addr.pointee.sa_family == sa_family_t(AF_INET6)
            ? socklen_t(MemoryLayout<sockaddr_in6>.size)
            : socklen_t(MemoryLayout<sockaddr_in>.size)
        let err = getnameinfo(addr, len, &hostBuffer, socklen_t(hostBuffer.count), nil, 0, NI_NUMERICHOST)
        guard err == 0 else { return nil }
        let raw = String(decoding: hostBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return raw.split(separator: "%").first.map(String.init)
    }

    public static func isGlobalUnicastIPv6(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        if lower == "::1" || lower == "::" { return false }
        if lower.hasPrefix("fe80:") || lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("ff") {
            return false
        }
        // Global unicast IPv6 is 2000::/3 (first hex digit 2 or 3)
        guard let first = lower.first else { return false }
        return first == "2" || first == "3"
    }

    public struct RouteInfo: Equatable, Sendable {
        public var defaultInterface: String?
        public var hasSplitDefault: Bool = false
        public var hasFakeIPRoute: Bool = false

        public init(defaultInterface: String? = nil, hasSplitDefault: Bool = false, hasFakeIPRoute: Bool = false) {
            self.defaultInterface = defaultInterface
            self.hasSplitDefault = hasSplitDefault
            self.hasFakeIPRoute = hasFakeIPRoute
        }
    }

    private static func inspectIPv4RoutingTable() async -> RouteInfo {
        let cmd = await ShellRunner.run(executable: "/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"], timeoutSeconds: 2.5)
        guard cmd.succeeded else { return RouteInfo() }
        return parseNetstatIPv4(cmd.stdout)
    }

    public static func parseNetstatIPv4(_ output: String) -> RouteInfo {
        var info = RouteInfo()
        var has0Slash1 = false
        var has128Slash1 = false

        for line in output.split(separator: "\n") {
            let cols = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard cols.count >= 4 else { continue }
            let dest = cols[0]
            let netif = cols[3]

            if dest == "default" && info.defaultInterface == nil {
                info.defaultInterface = netif
            } else if dest == "0/1" || dest == "0.0.0.0/1" {
                if netif.hasPrefix("utun") { has0Slash1 = true }
            } else if dest == "128.0/1" || dest == "128.0.0.0/1" {
                if netif.hasPrefix("utun") { has128Slash1 = true }
            } else if dest.hasPrefix("198.18") && netif.hasPrefix("utun") {
                info.hasFakeIPRoute = true
            }
        }
        info.hasSplitDefault = has0Slash1 && has128Slash1
        return info
    }
}
