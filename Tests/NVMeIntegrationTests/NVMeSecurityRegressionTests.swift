import Foundation
import Synchronization
import Testing
@testable import NVMeKit
@testable import NVMeMockTarget

@Suite("Security regressions (NVMeKit integration)", .timeLimit(.minutes(1)))
struct NVMeSecurityRegressionTests {
    private final class ScriptedController {
        let transport: MemoryPipe
        var deframer = NVMeTCPDeframer(maxPDUBytes: 4 << 20)
        let serializer = NVMeTCPSerializer()

        init(_ transport: MemoryPipe) { self.transport = transport }

        func nextPDU() async throws -> AnyNVMeTCPPDU {
            while true {
                if let raw = try deframer.next() { return try AnyNVMeTCPPDU.decode(raw) }
                guard let chunk = try await transport.receive() else { throw TransportError.closed }
                deframer.append(chunk)
            }
        }

        func send(_ pdu: some NVMeTCPPDU) async throws {
            try await transport.send(serializer.serialize(pdu.encode()))
        }

        func acceptQueueConnect(controllerID: UInt16 = 1, maxH2CData: UInt32 = 65536) async throws {
            guard case .icReq = try await nextPDU() else { throw TransportError.closed }
            try await send(ICRespPDU(pfv: 0, cpda: 0, digests: NVMeTCPDigests(), maxH2CData: maxH2CData))
            guard case .capsuleCmd(let cap) = try await nextPDU() else { throw TransportError.closed }
            let sqe = try SQE(bytes: cap.sqe)
            let cqe = CQE(dw0: UInt32(controllerID), commandID: sqe.commandID, status: .success)
            try await send(CapsuleRespPDU(cqe: cqe.encoded))
        }
    }

    @Test("S-20: R2T for an in-capsule write is refused")
    func r2tForInCapsuleWriteRefused() async throws {
        let (hostSide, ctrlSide) = MemoryPipe.pair()
        let ctrl = ScriptedController(ctrlSide)
        let queue = NVMeQueue(transport: hostSide, queueID: 1, entries: 16,
                              requestDigests: false, maxPDUBytes: 1 << 20, inCapsuleLimit: 16384)
        async let connect = queue.connect(host: testHost, subsystemNQN: "nqn.2026-08.test.example:disk0",
                                          controllerID: 1, keepAliveMS: 0)
        try await ctrl.acceptQueueConnect()
        _ = try await connect

        let writeTask = Task {
            let sqe = NVMeCommands.write(commandID: 0, nsid: 1, slba: 0, blocks: 1, blockSize: 512,
                                         fua: false, inCapsule: true)
            return try await queue.submit(sqe, data: Data(repeating: 0xAA, count: 512))
        }
        guard case .capsuleCmd(let cap) = try await ctrl.nextPDU() else {
            Issue.record("expected CapsuleCmd"); return
        }
        let cid = try SQE(bytes: cap.sqe).commandID
        try await ctrl.send(NVMeR2TPDU(cccid: cid, ttag: 1, offset: 0, length: 512))

        await #expect(throws: NVMeConnectionError.self) { _ = try await writeTask.value }
        await queue.close()
    }

    @Test("S-20: 1-byte R2T splitting is refused")
    func tinyR2TRefused() async throws {
        let (hostSide, ctrlSide) = MemoryPipe.pair()
        let ctrl = ScriptedController(ctrlSide)
        let queue = NVMeQueue(transport: hostSide, queueID: 1, entries: 16,
                              requestDigests: false, maxPDUBytes: 1 << 20, inCapsuleLimit: 0)
        async let connect = queue.connect(host: testHost, subsystemNQN: "nqn.2026-08.test.example:disk0",
                                          controllerID: 1, keepAliveMS: 0)
        try await ctrl.acceptQueueConnect()
        _ = try await connect

        let writeTask = Task {
            let sqe = NVMeCommands.write(commandID: 0, nsid: 1, slba: 0, blocks: 8, blockSize: 512,
                                         fua: false, inCapsule: false)
            return try await queue.submit(sqe, data: Data(repeating: 0xBB, count: 4096))
        }
        guard case .capsuleCmd(let cap) = try await ctrl.nextPDU() else { throw TransportError.closed }
        let cid = try SQE(bytes: cap.sqe).commandID
        try await ctrl.send(NVMeR2TPDU(cccid: cid, ttag: 1, offset: 0, length: 1))

        await #expect(throws: NVMeConnectionError.self) { _ = try await writeTask.value }
        await queue.close()
    }

    @Test("S-21: CAP.TO = 255 (127.5 s) is clamped by loginTimeout instead of stalling bring-up")
    func capTOMaximumIsClampedByLoginTimeout() async throws {
        let (hostSide, ctrlSide) = MemoryPipe.pair()
        let ctrl = ScriptedController(ctrlSide)
        let queue = NVMeQueue(transport: hostSide, queueID: 0, entries: 16,
                              requestDigests: false, maxPDUBytes: 64 << 10)

        let server = Task {
            try await ctrl.acceptQueueConnect(controllerID: 1)
            while let pdu = try? await ctrl.nextPDU() {
                guard case .capsuleCmd(let cap) = pdu else { continue }
                let sqe = try SQE(bytes: cap.sqe)
                if sqe.fabricsType == FabricsCommandType.propertyGet {
                    let offset = sqe.bytes.leU32(44)
                    if offset == NVMeProperty.cap {
                        // CAP.TO = 255 (127.5 s), NVM CSS = 1, MQES = 127.
                        let capVal: UInt64 = 127 | (UInt64(255) << 24) | (1 << 37)
                        try await ctrl.send(CapsuleRespPDU(cqe: CQE(
                            dw0: UInt32(capVal & 0xFFFF_FFFF),
                            dw1: UInt32(capVal >> 32),
                            commandID: sqe.commandID
                        ).encoded))
                    } else if offset == NVMeProperty.csts {
                        // Never becomes ready (RDY = 0).
                        try await ctrl.send(CapsuleRespPDU(cqe: CQE(dw0: 0, commandID: sqe.commandID).encoded))
                    }
                } else if sqe.fabricsType == FabricsCommandType.propertySet {
                    try await ctrl.send(CapsuleRespPDU(cqe: CQE(commandID: sqe.commandID).encoded))
                }
            }
        }

        let start = ContinuousClock.now
        await #expect(throws: DeadlineError.timedOut) {
            _ = try await NVMeController.bringUpAdminQueue(
                queue, host: testHost, subsystemNQN: "nqn.2026-08.test.example:disk0",
                keepAliveMS: 0, timeout: .milliseconds(500))
        }
        let elapsed = start.duration(to: ContinuousClock.now)
        #expect(elapsed < .seconds(3), "bring-up took \(elapsed); CAP.TO was not clamped")
        server.cancel()
        await queue.close()
    }

    /// Signals when the queue asks for another receive after processing a chunk.
    /// The send gate can hold a delivered capsule before submit starts waiting
    /// on the completion, just like a delayed transport send callback.
    private actor ObservedTransport: ConnectionTransport {
        let pipe: MemoryPipe
        let sent = SteeredNVMeTransport.Gate()
        private var lastChunk: Data?
        private let drained: AsyncStream<Data>.Continuation

        init(_ pipe: MemoryPipe, drained: AsyncStream<Data>.Continuation) {
            self.pipe = pipe
            self.drained = drained
        }

        func send(_ data: Data) async throws {
            try await pipe.send(data)
            await sent.pass()
        }

        func receive() async throws -> Data? {
            if let lastChunk { drained.yield(lastChunk) }
            lastChunk = try await pipe.receive()
            return lastChunk
        }

        func close() async {
            sent.release()
            drained.finish()
            await pipe.close()
        }
    }

    @Test("Cancelling a controller read releases its destination before returning")
    func cancelMidC2HDataDoesNotOverwriteReadBuffer() async throws {
        let fleet = NVMeFleet()
        let (hostSide, ctrlSide) = MemoryPipe.pair()
        let (drained, progress) = AsyncStream<Data>.makeStream()
        let io = ObservedTransport(hostSide, drained: progress)
        let controller = NVMeController(config: testControllerConfig(), policy: testPolicy()) {
            if await fleet.connectionsServed == 0 { return await fleet.makeTransport() }
            return io
        }
        let ctrl = ScriptedController(ctrlSide)
        async let activation: Void = controller.activate()
        try await ctrl.acceptQueueConnect()
        try await activation
        io.sent.close()
        defer { io.sent.release() }

        let buffer = ReadBuffer(count: 4096)
        let read = Task {
            let sqe = NVMeCommands.read(commandID: 0, nsid: 1, slba: 0, blocks: 8, blockSize: 512)
            return try await controller.execute(sqe, expectedRead: 4096, readInto: buffer.whole)
        }
        guard case .capsuleCmd(let cap) = try await ctrl.nextPDU() else { throw TransportError.closed }
        let cid = try SQE(bytes: cap.sqe).commandID
        let wire = ctrl.serializer.serialize(
            C2HDataPDU(cccid: cid, dataOffset: 0, data: Data(repeating: 0xCC, count: 4096),
                       last: true, success: true).encode())
        let first = wire.prefix(24 + 512)
        let tail = wire.dropFirst(first.count)
        try await ctrl.transport.send(first)
        var chunks = drained.makeAsyncIterator()
        while try #require(await chunks.next()) != first {}
        read.cancel()
        await #expect(throws: CancellationError.self) { _ = try await read.value }
        let replacement = Data(repeating: 0x33, count: 4096)
        buffer.write(replacement, at: 0)
        try await ctrl.transport.send(tail)
        #expect(await chunks.next() == tail)
        #expect(buffer.data() == replacement)
        io.sent.release()
        try await controller.logout()
        await fleet.shutdown()
    }

    @Test("S-23: NVMeDiscovery filters spoofed IQNs and port 0, and brackets IPv6 addresses")
    func nvmeDiscoverySanitizesEntries() async throws {
        var cfg = MockNVMeConfig()
        cfg.discoveryEntries = [
            (subnqn: "iqn.2026-08.evil.example:spoof", traddr: "10.0.0.1", trsvcid: "4420"),
            (subnqn: "nqn.2026-08.test.example:portzero", traddr: "10.0.0.2", trsvcid: "0"),
            (subnqn: "nqn.2026-08.test.example:v6disk", traddr: "2001:db8::1", trsvcid: "4420"),
        ]
        let subsystem = MockNVMeSubsystem(config: cfg)
        let (hostSide, targetSide) = MemoryPipe.pair()
        let serve = Task { await subsystem.serve(targetSide) }

        let targets = try await NVMeDiscovery.getLogPage(transport: hostSide, host: testHost)
        #expect(targets == [DiscoveredTarget(name: "nqn.2026-08.test.example:v6disk",
                                              addresses: ["[2001:db8::1]:4420"])])
        await serve.value
    }

    @Test("S-26: concurrent NVMeController.activate() coalesces onto one bring-up")
    func concurrentActivateCoalesces() async throws {
        let fleet = NVMeFleet()
        actor Counter {
            var count = 0
            func inc() { count += 1 }
        }
        let connects = Counter()
        let controller = NVMeController(config: testControllerConfig(), policy: testPolicy()) {
            await connects.inc()
            try await Task.sleep(for: .milliseconds(30))
            return await fleet.makeTransport()
        }
        async let a: Void = controller.activate()
        async let b: Void = controller.activate()
        _ = try await (a, b)
        // One admin queue + one I/O queue = 2 connections (not 4).
        #expect(await connects.count == 2)
        try await controller.logout()
        await fleet.shutdown()
    }

    @Test func cancellingTheOnlyActivationWaiterAllowsAFreshLogin() async throws {
        let gate = SteeredNVMeTransport.Gate()
        gate.close()
        defer { gate.release() }
        let (started, notify) = AsyncStream<Void>.makeStream()
        let attempts = Mutex(0)
        let cancelled = Mutex(0)
        let fleet = NVMeFleet()
        let controller = NVMeController(config: testControllerConfig(), policy: testPolicy()) {
            attempts.withLock { $0 += 1 }
            notify.yield(())
            await gate.pass()
            if Task.isCancelled {
                cancelled.withLock { $0 += 1 }
                throw CancellationError()
            }
            return await fleet.makeTransport()
        }
        let first = Task { try await controller.activate() }
        var starts = started.makeAsyncIterator()
        _ = await starts.next()
        first.cancel()
        await #expect(throws: CancellationError.self) {
            try await withDeadline(.seconds(2)) { try await first.value }
        }
        gate.release()
        try await controller.activate()
        #expect(attempts.withLock { $0 } == 3)
        #expect(cancelled.withLock { $0 } == 1)
        #expect(await fleet.connectionsServed == 2)
        try await controller.logout()
        await fleet.shutdown()
    }

    @Test func cancellationAfterQueuePublicationPreservesSuccess() async throws {
        let waiter = Mutex<Task<Void, any Error>?>(nil)
        let fleet = NVMeFleet()
        let config = testControllerConfig {
            $0.debugLog = { line in
                if line.hasPrefix("NVMeController.activate finished") {
                    waiter.withLock { $0 }?.cancel()
                }
            }
        }
        let controller = NVMeController(config: config, policy: testPolicy()) { await fleet.makeTransport() }
        let gate = SteeredNVMeTransport.Gate()
        gate.close()
        let login = Task {
            await gate.pass()
            try await controller.activate()
        }
        waiter.withLock { $0 = login }
        gate.release()
        try await login.value
        #expect(login.isCancelled)
        #expect(await controller.ioQueueCount == 1)
        try await controller.logout()
        await fleet.shutdown()
    }

    // Exercise cancellation during the admin and I/O queue handshakes.
    @Test(arguments: [1, 2], [false, true])
    func cancellingASilentHandshakeAllowsAFreshLogin(stalledConnection: Int, viaLogout: Bool) async throws {
        let attempts = Mutex(0)
        let fleet = NVMeFleet()
        let (host, peer) = MemoryPipe.pair()
        var policy = testPolicy()
        policy.loginTimeout = nil
        let controller = NVMeController(config: testControllerConfig(), policy: policy) {
            let attempt = attempts.withLock { $0 += 1; return $0 }
            if attempt == stalledConnection { return host }
            return await fleet.makeTransport()
        }
        let first = Task { try await controller.activate() }
        // Receipt of ICReq proves the transport exists and is owned by this attempt.
        _ = try #require(try await peer.receive())
        do {
            if viaLogout {
                try await withDeadline(.seconds(2)) { try await controller.logout() }
                await #expect(throws: (any Error).self) { try await first.value }
            } else {
                first.cancel()
                await #expect(throws: CancellationError.self) {
                    try await withDeadline(.seconds(2)) { try await first.value }
                }
            }
            let eof = try await withDeadline(.seconds(2)) { try await peer.receive() }
            #expect(eof == nil)
            #expect(await controller.ioQueueCount == 0)
            try await withDeadline(.seconds(2)) { try await controller.activate() }
            #expect(attempts.withLock { $0 } == stalledConnection + 2)
        } catch {
            await peer.close()
            await fleet.shutdown()
            throw error
        }
        try await controller.logout()
        await fleet.shutdown()
    }

    @Test func cancellingOneActivationWaiterPreservesTheSharedLogin() async throws {
        let gate = SteeredNVMeTransport.Gate()
        gate.close()
        defer { gate.release() }
        let (started, notify) = AsyncStream<Void>.makeStream()
        let attempts = Mutex(0)
        let fleet = NVMeFleet()
        let controller = NVMeController(config: testControllerConfig(), policy: testPolicy()) {
            attempts.withLock { $0 += 1 }
            notify.yield(())
            await gate.pass()
            try Task.checkCancellation()
            return await fleet.makeTransport()
        }
        let first = Task { try await controller.activate() }
        var starts = started.makeAsyncIterator()
        _ = await starts.next()

        // Both calls run on the controller. Queue the cancellation on that
        // actor so it runs when the second caller suspends waiting for login.
        func join(_ controller: isolated NVMeController) async throws {
            Task {
                _ = controller.ioQueueCount
                first.cancel()
            }
            try await controller.activate()
        }
        let second = Task { try await join(controller) }
        await #expect(throws: CancellationError.self) {
            try await withDeadline(.seconds(2)) { try await first.value }
        }
        gate.release()
        try await second.value
        #expect(attempts.withLock { $0 } == 2)
        #expect(await fleet.connectionsServed == 2)
        try await controller.logout()
        await fleet.shutdown()
    }

    @Test("D-09: MockNVMeTarget refuses Get Log Page numd=UInt32.max and Write slba=UInt64.max without trapping")
    func mockNVMeHandlesOverflowingClientCommands() async throws {
        let subsystem = MockNVMeSubsystem()
        let (adminHost, adminTarget) = MemoryPipe.pair()
        let adminServe = Task { await subsystem.serve(adminTarget) }

        let admin = NVMeQueue(transport: adminHost, queueID: 0, entries: 16,
                              requestDigests: false, maxPDUBytes: 64 << 10)
        let (cntlid, _) = try await NVMeController.bringUpAdminQueue(
            admin, host: testHost, subsystemNQN: subsystem.config.subsystemNQN, keepAliveMS: 0)

        // Malformed Get Log Page with numd = 0xFFFF_FFFF and offset = UInt64.max.
        var badLog = SQE()
        badLog.opcode = NVMeOpcode.Admin.getLogPage
        badLog.sgl = .transport(length: 0)
        badLog.bytes.setU8(NVMeLogPage.discovery, 40)
        badLog.bytes.setLE16(0xFFFF, 42)
        badLog.bytes.setLE16(0xFFFF, 44)
        badLog.bytes.setLE64(UInt64.max, 48)
        let logComp = try await admin.submit(badLog)
        #expect(!logComp.cqe.status.isSuccess)

        let (ioHost, ioTarget) = MemoryPipe.pair()
        let ioServe = Task { await subsystem.serve(ioTarget) }
        let io = NVMeQueue(transport: ioHost, queueID: 1, entries: 16,
                           requestDigests: false, maxPDUBytes: 1 << 20)
        _ = try await io.connect(host: testHost, subsystemNQN: subsystem.config.subsystemNQN,
                                 controllerID: cntlid, keepAliveMS: 0)

        let badWrite = NVMeCommands.write(commandID: 0, nsid: 1, slba: UInt64.max, blocks: 1,
                                          blockSize: 512, fua: false, inCapsule: true)
        let writeComp = try await io.submit(badWrite, data: Data(count: 512))
        #expect(!writeComp.cqe.status.isSuccess)

        await io.close()
        await admin.close()
        await ioServe.value
        await adminServe.value
    }
}
