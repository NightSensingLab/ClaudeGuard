import Foundation
import SystemConfiguration

public final class SystemProxyMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.claudeguard.systemproxy", qos: .userInitiated)
    private var dynamicStore: SCDynamicStore?
    private var changeHandler: (@Sendable (SystemProxyStatus, String) -> Void)?

    public init() {}

    deinit {
        stopObserving()
    }

    public static func readCurrentProxyStatus() -> SystemProxyStatus {
        guard let rawDict = SCDynamicStoreCopyProxies(nil) as? [String: Any] else {
            return SystemProxyStatus()
        }
        return parseProxyDictionary(rawDict)
    }

    public static func parseProxyDictionary(_ dict: [String: Any]) -> SystemProxyStatus {
        func boolVal(_ key: String) -> Bool {
            if let num = dict[key] as? NSNumber { return num.intValue != 0 }
            if let b = dict[key] as? Bool { return b }
            return false
        }
        func intVal(_ key: String) -> Int? {
            if let num = dict[key] as? NSNumber { return num.intValue }
            if let i = dict[key] as? Int { return i }
            return nil
        }
        func strVal(_ key: String) -> String? {
            dict[key] as? String
        }

        let exceptions = (dict[kSCPropNetProxiesExceptionsList as String] as? [String]) ?? []

        return SystemProxyStatus(
            httpEnabled: boolVal(kSCPropNetProxiesHTTPEnable as String),
            httpHost: strVal(kSCPropNetProxiesHTTPProxy as String),
            httpPort: intVal(kSCPropNetProxiesHTTPPort as String),
            httpsEnabled: boolVal(kSCPropNetProxiesHTTPSEnable as String),
            httpsHost: strVal(kSCPropNetProxiesHTTPSProxy as String),
            httpsPort: intVal(kSCPropNetProxiesHTTPSPort as String),
            socksEnabled: boolVal(kSCPropNetProxiesSOCKSEnable as String),
            socksHost: strVal(kSCPropNetProxiesSOCKSProxy as String),
            socksPort: intVal(kSCPropNetProxiesSOCKSPort as String),
            pacEnabled: boolVal(kSCPropNetProxiesProxyAutoConfigEnable as String),
            pacURL: strVal(kSCPropNetProxiesProxyAutoConfigURLString as String),
            exceptionsList: exceptions
        )
    }

    public func startObserving(onChange: @escaping @Sendable (SystemProxyStatus, String) -> Void) {
        stopObserving()
        self.changeHandler = onChange

        var context = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )

        let callback: SCDynamicStoreCallBack = { _, changedKeys, info in
            guard let info else { return }
            let monitor = Unmanaged<SystemProxyMonitor>.fromOpaque(info).takeUnretainedValue()
            let keys = (changedKeys as? [String]) ?? []
            let summary = keys.joined(separator: ", ")
            let current = SystemProxyMonitor.readCurrentProxyStatus()
            monitor.changeHandler?(current, summary.isEmpty ? "系统网络配置变化" : summary)
        }

        guard let store = SCDynamicStoreCreate(nil, "com.claudeguard.networkwatcher" as CFString, callback, &context) else {
            return
        }

        let watchedKeys: [CFString] = [
            "State:/Network/Global/Proxies" as CFString,
            "State:/Network/Global/IPv4" as CFString,
            "State:/Network/Global/IPv6" as CFString,
            "State:/Network/Global/DNS" as CFString
        ]
        let watchedPatterns: [CFString] = [
            "State:/Network/Interface/utun.*/IPv4" as CFString,
            "State:/Network/Interface/en.*/IPv4" as CFString
        ]

        SCDynamicStoreSetNotificationKeys(store, watchedKeys as CFArray, watchedPatterns as CFArray)
        SCDynamicStoreSetDispatchQueue(store, queue)
        self.dynamicStore = store
    }

    public func stopObserving() {
        if let store = dynamicStore {
            SCDynamicStoreSetDispatchQueue(store, nil)
            dynamicStore = nil
        }
        changeHandler = nil
    }
}
