import SwiftUI
import AppKit
import ClaudeGuardCore

struct LogsTabView: View {
    @ObservedObject var vm: GuardViewModel

    private var filteredEvents: [AuditEvent] {
        vm.auditEvents.filter { event in
            if let lvl = vm.logFilterLevel, event.level != lvl { return false }
            let q = vm.logSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                return event.title.localizedCaseInsensitiveContains(q) ||
                    event.detail.localizedCaseInsensitiveContains(q) ||
                    (event.exitIP?.localizedCaseInsensitiveContains(q) == true) ||
                    (event.countryCode?.localizedCaseInsensitiveContains(q) == true)
            }
            return true
        }
    }

    var body: some View {
        VStack(spacing: 12) {
            HStack(spacing: 8) {
                filterPill(title: "全部 (\(vm.auditEvents.count))", level: nil)
                filterPill(title: "熔断保护", level: .critical)
                filterPill(title: "预警", level: .warning)
                filterPill(title: "安全", level: .success)
                filterPill(title: "系统信息", level: .info)

                Spacer()

                TextField("搜索日志 / IP / 国家", text: $vm.logSearchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 180)

                Button("导出") { exportLogs() }
                    .buttonStyle(.bordered)

                Button("清空") { vm.clearLogs() }
                    .buttonStyle(.bordered)
            }
            .padding(.horizontal, 20)
            .padding(.top, 16)

            if filteredEvents.isEmpty {
                ContentUnavailableView(
                    "暂无匹配的安全审计日志",
                    systemImage: "doc.text.magnifyingglass",
                    description: Text("实时监控的代理变动、熔断记录与恢复事件都会记录在这里。")
                )
            } else {
                List(filteredEvents) { event in
                    HStack(alignment: .top, spacing: 10) {
                        Text(event.level.rawValue)
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 3)
                            .background(RoundedRectangle(cornerRadius: 5).fill(badgeColor(event.level)))
                            .frame(width: 64)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(event.title)
                                    .font(.system(size: 12, weight: .semibold))
                                Spacer()
                                if let ip = event.exitIP {
                                    Text("\(CountryCatalog.flag(for: event.countryCode)) \(ip)")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Text(Self.timeFormatter.string(from: event.timestamp))
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.tertiary)
                            }
                            Text(event.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.vertical, 4)
                }
                .listStyle(.inset(alternatesRowBackgrounds: true))
            }
        }
    }

    private func filterPill(title: String, level: AuditLevel?) -> some View {
        let active = (vm.logFilterLevel == level)
        return Button(title) {
            vm.logFilterLevel = level
        }
        .buttonStyle(.bordered)
        .tint(active ? .accentColor : .secondary)
        .controlSize(.small)
    }

    private func badgeColor(_ level: AuditLevel) -> Color {
        switch level {
        case .critical: return .red
        case .warning: return .orange
        case .success: return .green
        case .info: return .blue
        }
    }

    private func exportLogs() {
        let panel = NSSavePanel()
        panel.title = "导出 ClaudeGuard 安全审计日志"
        panel.nameFieldStringValue = "claudeguard-audit-log.txt"
        if panel.runModal() == .OK, let url = panel.url {
            let lines = vm.auditEvents.map { ev in
                "[\(Self.fullFormatter.string(from: ev.timestamp))] [\(ev.level.rawValue)] \(ev.title) | IP=\(ev.exitIP ?? "-") (\(ev.countryCode ?? "-")) | \(ev.detail)"
            }
            try? lines.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
        }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    private static let fullFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()
}
