import Foundation

public struct CountryInfo: Identifiable, Hashable, Sendable {
    public let code: String
    public let chineseName: String
    public let englishName: String
    public let flag: String
    public let isHighRiskForClaude: Bool
    public let isOfficiallySupported: Bool

    public var id: String { code }

    public var displayLabel: String {
        "\(flag) \(chineseName) (\(code))"
    }
}

public enum CountryCatalog {
    public static let all: [CountryInfo] = [
        // Common safe / Anthropic supported regions
        CountryInfo(code: "US", chineseName: "美国", englishName: "United States", flag: "🇺🇸", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "JP", chineseName: "日本", englishName: "Japan", flag: "🇯🇵", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "SG", chineseName: "新加坡", englishName: "Singapore", flag: "🇸🇬", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "GB", chineseName: "英国", englishName: "United Kingdom", flag: "🇬🇧", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "DE", chineseName: "德国", englishName: "Germany", flag: "🇩🇪", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "IT", chineseName: "意大利", englishName: "Italy", flag: "🇮🇹", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "FR", chineseName: "法国", englishName: "France", flag: "🇫🇷", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "NL", chineseName: "荷兰", englishName: "Netherlands", flag: "🇳🇱", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "CA", chineseName: "加拿大", englishName: "Canada", flag: "🇨🇦", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "AU", chineseName: "澳大利亚", englishName: "Australia", flag: "🇦🇺", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "TW", chineseName: "中国台湾", englishName: "Taiwan", flag: "🇹🇼", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "KR", chineseName: "韩国", englishName: "South Korea", flag: "🇰🇷", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "CH", chineseName: "瑞士", englishName: "Switzerland", flag: "🇨🇭", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "SE", chineseName: "瑞典", englishName: "Sweden", flag: "🇸🇪", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "IE", chineseName: "爱尔兰", englishName: "Ireland", flag: "🇮🇪", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "FI", chineseName: "芬兰", englishName: "Finland", flag: "🇫🇮", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "NO", chineseName: "挪威", englishName: "Norway", flag: "🇳🇴", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "ES", chineseName: "西班牙", englishName: "Spain", flag: "🇪🇸", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "PL", chineseName: "波兰", englishName: "Poland", flag: "🇵🇱", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "AT", chineseName: "奥地利", englishName: "Austria", flag: "🇦🇹", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "BE", chineseName: "比利时", englishName: "Belgium", flag: "🇧🇪", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "NZ", chineseName: "新西兰", englishName: "New Zealand", flag: "🇳🇿", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "IN", chineseName: "印度", englishName: "India", flag: "🇮🇳", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "BR", chineseName: "巴西", englishName: "Brazil", flag: "🇧🇷", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "MY", chineseName: "马来西亚", englishName: "Malaysia", flag: "🇲🇾", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "TH", chineseName: "泰国", englishName: "Thailand", flag: "🇹🇭", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "VN", chineseName: "越南", englishName: "Vietnam", flag: "🇻🇳", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "TR", chineseName: "土耳其", englishName: "Turkey", flag: "🇹🇷", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "AE", chineseName: "阿联酋", englishName: "UAE", flag: "🇦🇪", isHighRiskForClaude: false, isOfficiallySupported: true),
        CountryInfo(code: "LU", chineseName: "卢森堡", englishName: "Luxembourg", flag: "🇱🇺", isHighRiskForClaude: false, isOfficiallySupported: true),
        // High-risk / unsupported regions for Anthropic Claude
        CountryInfo(code: "CN", chineseName: "中国大陆", englishName: "China Mainland", flag: "🇨🇳", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "HK", chineseName: "中国香港", englishName: "Hong Kong", flag: "🇭🇰", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "MO", chineseName: "中国澳门", englishName: "Macau", flag: "🇲🇴", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "RU", chineseName: "俄罗斯", englishName: "Russia", flag: "🇷🇺", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "BY", chineseName: "白俄罗斯", englishName: "Belarus", flag: "🇧🇾", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "KP", chineseName: "朝鲜", englishName: "North Korea", flag: "🇰🇵", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "IR", chineseName: "伊朗", englishName: "Iran", flag: "🇮🇷", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "SY", chineseName: "叙利亚", englishName: "Syria", flag: "🇸🇾", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "CU", chineseName: "古巴", englishName: "Cuba", flag: "🇨🇺", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "VE", chineseName: "委内瑞拉", englishName: "Venezuela", flag: "🇻🇪", isHighRiskForClaude: true, isOfficiallySupported: false),
        CountryInfo(code: "AF", chineseName: "阿富汗", englishName: "Afghanistan", flag: "🇦🇫", isHighRiskForClaude: true, isOfficiallySupported: false)
    ]

    public static let byCode: [String: CountryInfo] = Dictionary(uniqueKeysWithValues: all.map { ($0.code, $0) })

    public static let defaultAllowedCountries: Set<String> = [
        "US", "JP", "SG", "GB", "DE", "IT", "FR", "NL", "CA", "AU", "TW", "KR", "CH", "SE", "IE", "FI", "NO", "ES", "AT", "BE", "NZ", "LU"
    ]

    public static let defaultBlockedCountries: Set<String> = [
        "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE", "AF"
    ]

    public static func info(for code: String?) -> CountryInfo? {
        guard let code = code?.uppercased() else { return nil }
        return byCode[code]
    }

    public static func flag(for code: String?) -> String {
        guard let code = code?.uppercased(), code.count == 2 else { return "🌐" }
        if let known = byCode[code] { return known.flag }
        let base: UInt32 = 127397
        var scalarView = String.UnicodeScalarView()
        for scalar in code.unicodeScalars {
            if let mapped = UnicodeScalar(base + scalar.value) {
                scalarView.append(mapped)
            }
        }
        return String(scalarView)
    }

    public static func displayName(for code: String?) -> String {
        guard let code = code?.uppercased(), !code.isEmpty else { return "未知地区" }
        if let info = byCode[code] {
            return "\(info.flag) \(info.chineseName) (\(info.code))"
        }
        return "\(flag(for: code)) \(code)"
    }
}
