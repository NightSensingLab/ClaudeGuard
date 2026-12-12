import Foundation
import Darwin

public struct ProcessActionOutcome: Sendable {
    public let action: ClaudeProcessAction
    public let affectedPIDs: [Int32]
    public let message: String
}

public enum ClaudeProcessController {
    public struct MatchedProcess: Sendable {
        public let pid: Int32
        public let stat: String
        public let command: String

        public var isMainApp: Bool {
            command.hasSuffix("/Claude.app/Contents/MacOS/Claude") ||
            command.contains("/Claude.app/Contents/MacOS/Claude ")
        }

        public var isStopped: Bool {
            stat.contains("T")
        }
    }

    public static func inspectStatus() async -> ClaudeProcessStatus {
        let processes = await listClaudeDesktopProcesses()
        guard !processes.isEmpty else {
            return ClaudeProcessStatus(isRunning: false, isFrozen: false, pids: [], mainPID: nil)
        }
        let mainPID = processes.first(where: \.isMainApp)?.pid ?? processes.first?.pid
        let allFrozen = processes.allSatisfy(\.isStopped)
        return ClaudeProcessStatus(
            isRunning: true,
            isFrozen: allFrozen,
            pids: processes.map(\.pid),
            mainPID: mainPID
        )
    }

    public static func freezeClaude() async -> ProcessActionOutcome {
        let processes = await listClaudeDesktopProcesses()
        guard !processes.isEmpty else {
            return ProcessActionOutcome(action: .freeze, affectedPIDs: [], message: "Claude Desktop 当前未运行")
        }

        // Freeze helper / network / crashpad processes FIRST, then main app process
        let ordered = processes.sorted { !$0.isMainApp && $1.isMainApp }
        var frozenPIDs: [Int32] = []
        for proc in ordered {
            if Darwin.kill(proc.pid, SIGSTOP) == 0 {
                frozenPIDs.append(proc.pid)
            }
        }
        return ProcessActionOutcome(
            action: .freeze,
            affectedPIDs: frozenPIDs,
            message: "已瞬时冻结 Claude Desktop (\(frozenPIDs.count) 个进程)"
        )
    }

    public static func resumeClaude() async -> ProcessActionOutcome {
        let processes = await listClaudeDesktopProcesses()
        guard !processes.isEmpty else {
            return ProcessActionOutcome(action: .freeze, affectedPIDs: [], message: "Claude Desktop 当前未运行")
        }

        // Resume main app FIRST, then helpers
        let ordered = processes.sorted { $0.isMainApp && !$1.isMainApp }
        var resumedPIDs: [Int32] = []
        for proc in ordered {
            if Darwin.kill(proc.pid, SIGCONT) == 0 {
                resumedPIDs.append(proc.pid)
            }
        }
        return ProcessActionOutcome(
            action: .freeze,
            affectedPIDs: resumedPIDs,
            message: "已解冻恢复 Claude Desktop (\(resumedPIDs.count) 个进程)"
        )
    }

    public static func terminateClaude() async -> ProcessActionOutcome {
        let processes = await listClaudeDesktopProcesses()
        guard !processes.isEmpty else {
            return ProcessActionOutcome(action: .terminate, affectedPIDs: [], message: "Claude Desktop 当前未运行")
        }

        // Resume first in case processes were SIGSTOP'd, then SIGTERM
        var targeted: [Int32] = []
        for proc in processes {
            if proc.isStopped {
                _ = Darwin.kill(proc.pid, SIGCONT)
            }
            if Darwin.kill(proc.pid, SIGTERM) == 0 {
                targeted.append(proc.pid)
            }
        }

        // Brief wait, then SIGKILL any stragglers to ensure zero lingering network activity
        try? await Task.sleep(nanoseconds: 700_000_000)
        let remaining = await listClaudeDesktopProcesses()
        for proc in remaining {
            _ = Darwin.kill(proc.pid, SIGKILL)
            if !targeted.contains(proc.pid) {
                targeted.append(proc.pid)
            }
        }

        return ProcessActionOutcome(
            action: .terminate,
            affectedPIDs: targeted,
            message: "已强制关闭 Claude Desktop (\(targeted.count) 个进程)"
        )
    }

    public static func launchClaudeApp() async -> Bool {
        let candidates = [
            "/Applications/Claude.app",
            (NSHomeDirectory() as NSString).appendingPathComponent("Applications/Claude.app")
        ]
        guard let appPath = candidates.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            return false
        }
        let res = await ShellRunner.run(executable: "/usr/bin/open", arguments: ["-a", appPath], timeoutSeconds: 4.0)
        return res.succeeded
    }

    private static func listClaudeDesktopProcesses() async -> [MatchedProcess] {
        let myPID = getpid()
        let res = await ShellRunner.run(
            executable: "/bin/ps",
            arguments: ["-axo", "pid=,stat=,comm="],
            timeoutSeconds: 2.0
        )
        guard res.succeeded else { return [] }
        return parseClaudeProcesses(psOutput: res.stdout, excludingPID: myPID)
    }

    public static func parseClaudeProcesses(psOutput: String, excludingPID: Int32) -> [MatchedProcess] {
        var result: [MatchedProcess] = []
        for rawLine in psOutput.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }

            // Parse: PID STAT COMMAND...
            let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard parts.count == 3,
                  let pid = Int32(parts[0]),
                  pid != excludingPID else {
                continue
            }
            let stat = String(parts[1])
            let command = String(parts[2])

            // Strictly match ONLY Claude Desktop bundle processes, never ClaudeGuard or unrelated CLI tools
            if command.contains("/Claude.app/") && !command.contains("ClaudeGuard") {
                result.append(MatchedProcess(pid: pid, stat: stat, command: command))
            }
        }
        return result
    }
}
