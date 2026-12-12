import SwiftUI
import ClaudeGuardCore

enum DashboardTab: String, CaseIterable, Identifiable {
    case monitor = "实时监控"
    case rules = "风控策略"
    case clashProxy = "代理与 Clash"
    case logs = "审计日志"
    case system = "系统与防火墙"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .monitor: return "waveform.path.ecg"
        case .rules: return "slider.horizontal.3"
        case .clashProxy: return "network.badge.shield.half.filled"
        case .logs: return "doc.text.magnifyingglass"
        case .system: return "lock.shield"
        }
    }
}

struct MainDashboardView: View {
    @ObservedObject var vm: GuardViewModel

    private var selectedTabBinding: Binding<DashboardTab> {
        Binding(
            get: { DashboardTab(rawValue: vm.selectedDashboardTabRaw) ?? .monitor },
            set: { vm.selectedDashboardTabRaw = $0.rawValue }
        )
    }

    private var currentTab: DashboardTab {
        DashboardTab(rawValue: vm.selectedDashboardTabRaw) ?? .monitor
    }

    var body: some View {
        NavigationSplitView {
            VStack(spacing: 0) {
                sidebarBrandHeader
                List(DashboardTab.allCases, selection: selectedTabBinding) { tab in
                    Label {
                        HStack {
                            Text(tab.rawValue)
                            Spacer()
                            if tab == .system && !vm.firewallStatus.isReadyForZeroPromptKillSwitch {
                                Circle().fill(Color.orange).frame(width: 7, height: 7)
                            } else if tab == .monitor && vm.state.isProtected {
                                Circle().fill(Color.red).frame(width: 7, height: 7)
                            }
                        }
                    } icon: {
                        Image(systemName: tab.icon)
                    }
                    .tag(tab)
                }
                .listStyle(.sidebar)
                sidebarQuickStatus
            }
            .navigationSplitViewColumnWidth(min: 195, ideal: 215, max: 245)
        } detail: {
            Group {
                switch currentTab {
                case .monitor:
                    MonitorTabView(vm: vm, onJumpToSystem: { vm.selectedDashboardTabRaw = DashboardTab.system.rawValue })
                case .rules:
                    RulesTabView(vm: vm)
                case .clashProxy:
                    ClashProxyTabView(vm: vm)
                case .logs:
                    LogsTabView(vm: vm)
                case .system:
                    SystemFirewallTabView(vm: vm)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .windowBackgroundColor))
        }
        .frame(minWidth: 900, minHeight: 620)
    }

    private var sidebarBrandHeader: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color(red: 0.14, green: 0.56, blue: 0.96), Color(red: 0.10, green: 0.72, blue: 0.56)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .frame(width: 34, height: 34)
                Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundStyle(.white)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text("ClaudeGuard")
                    .font(.system(size: 14, weight: .bold))
                Text("Claude 网络保护卫士")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private var sidebarQuickStatus: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider()
            HStack(spacing: 6) {
                Circle()
                    .fill(vm.accentColor)
                    .frame(width: 8, height: 8)
                Text(vm.menuBarShortTitle)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                Spacer()
                Text(vm.snapshot.claudeProcess.isFrozen ? "已冻结" : (vm.snapshot.claudeProcess.isRunning ? "运行中" : "未启动"))
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
    }
}
