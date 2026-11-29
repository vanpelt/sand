import Foundation
import Testing
@testable import sand

/// Tunnel starts fail with `stderr` until `failures` run out; exec probes then see the port open.
private final class FlakyTunnelRunner: ProcessRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var remainingFailures: Int
    private let stderr: String
    private(set) var tunnelStarts = 0
    private var tunnelUp = false

    init(failures: Int, stderr: String) {
        self.remainingFailures = failures
        self.stderr = stderr
    }

    func run(executable: String, arguments: [String], wait: Bool) async throws -> ProcessResult? {
        let up = lock.withLock { tunnelUp }
        return ProcessResult(stdout: up ? "SAND_TUNNEL_OK\n" : "", stderr: "", exitCode: 0)
    }

    func start(executable: String, arguments: [String]) throws -> ProcessHandle {
        let fails = lock.withLock { () -> Bool in
            tunnelStarts += 1
            if remainingFailures > 0 {
                remainingFailures -= 1
                return true
            }
            tunnelUp = true
            return false
        }
        let stderr = self.stderr
        return ProcessHandle(
            waitAsync: { ProcessResult(stdout: "", stderr: fails ? stderr : "", exitCode: fails ? 255 : 0) },
            terminate: {},
            hasExited: { fails }
        )
    }
}

@Suite struct ReverseTunnelLoginRetryTests {
    static let denied = "Permission denied, please try again.\nPermission denied, please try again.\nadmin@192.168.97.146: Permission denied (publickey,password,keyboard-interactive)."
    let logger = Logger(label: "test", minimumLevel: .critical)

    private func start(_ runner: FlakyTunnelRunner, started: inout Int) async throws -> ProcessHandle {
        let ssh = SSHClient(processRunner: runner, host: "192.168.97.146", config: .init(user: "admin", password: "pw", port: 22))
        return try await ReverseTunnel.start(
            ssh: ssh, remotePort: 3128, localPort: 50000, timeout: 5, logger: logger, label: "test tunnel",
            retryDelay: 0, onStart: { _ in started += 1 }
        )
    }

    @Test func rejectedLoginIsRetried() async throws {
        let runner = FlakyTunnelRunner(failures: 2, stderr: Self.denied)
        var started = 0
        _ = try await start(runner, started: &started)
        #expect(runner.tunnelStarts == 3)
        #expect(started == 3)
    }

    @Test func givesUpAfterThreeRejectedLogins() async throws {
        let runner = FlakyTunnelRunner(failures: 3, stderr: Self.denied)
        var started = 0
        await #expect(throws: NetworkEnforcementError.self) { _ = try await start(runner, started: &started) }
        #expect(runner.tunnelStarts == ReverseTunnel.loginAttempts)
    }

    @Test func otherTunnelFailuresAreNotRetried() async throws {
        let runner = FlakyTunnelRunner(failures: 1, stderr: "Warning: remote port forwarding failed for listen port 3128")
        var started = 0
        await #expect(throws: NetworkEnforcementError.self) { _ = try await start(runner, started: &started) }
        #expect(runner.tunnelStarts == 1)
    }
}
