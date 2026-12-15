import SwiftUI
import ClaudeGuardCore

struct EmergencyAlertView: View {
    @ObservedObject var vm: GuardViewModel
    let title: String
    let detail: String
    let onOpenDashboard: () -> Void
    let onDismiss: () -> Void

    private var isRecoveredNow: Bool {
        if case .protected(_, _, _, let recovered, _) = vm.state {
            return recovered
        }
        return !vm.state.isProtected
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(Color.red.opacity(0.2))
                        .frame(width: 48, height: 48)
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 24, weight: .bold))
                        .foregroundStyle(.red)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text("Claude 断网保护已自动触发！")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(.red)
                    Text(title)
                        .font(.system(size: 13, weight: .semibold))
                }
                Spacer()
            }

            Text(detail)
                .font(.system(size: 12))
                .foregroundStyle(.primary)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color.red.opacity(0.08))
                )

            HStack(spacing: 8) {
                Circle()
                    .fill(isRecoveredNow ? Color.green : Color.orange)
                    .frame(width: 8, height: 8)
                Text(
                    isRecoveredNow
                        ? "当前复检：代理路由已恢复安全 (\(CountryCatalog.displayName(for: vm.snapshot.effectiveCountryCode)) · \(vm.snapshot.effectiveExitIP ?? "-"))"
                        : (vm.recoveryCountdownText.map { "将在 \($0) 后自动复检，代理恢复正常将自动解除熔断（也可随时手动点「立即体检」）。" } ?? "当前复检：代理仍处于风险或故障状态，请先切回安全节点。")
                )
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(isRecoveredNow ? .green : .orange)
            }

            HStack {
                Button("打开主控台查看详情") {
                    onOpenDashboard()
                    onDismiss()
                }
                .buttonStyle(.bordered)

                Spacer()

                Button("保持保护并关闭提示") {
                    onDismiss()
                }
                .buttonStyle(.bordered)

                if isRecoveredNow {
                    Button {
                        vm.releaseProtection(alsoRelaunchClaude: false)
                        onDismiss()
                    } label: {
                        Label("确认安全并解除保护", systemImage: "lock.open.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                }
            }
        }
        .padding(18)
        .frame(width: 490)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}
