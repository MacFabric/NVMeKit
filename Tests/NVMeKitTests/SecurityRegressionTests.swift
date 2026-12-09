import Foundation
import Testing
@testable import NVMeKit

@Suite("Security regressions (NVMeKit unit)")
struct SecurityRegressionTests {
    @Test("S-19: NVMeTCPDeframer.next() and nextHead() both reject PDO != 0 with zero data bytes")
    func pdoWithZeroDataLengthRejectedInBothModes() {
        for digests in [NVMeTCPDigests(header: false, data: true), NVMeTCPDigests(header: false, data: false)] {
            let ddgst = digests.data ? 4 : 0
            let hlen: UInt8 = 24
            let pdo: UInt8 = 24
            let plen = UInt32(Int(pdo) + ddgst)
            var pdu = NVMeTCPHeader(
                type: NVMeTCPPDUType.c2hData.rawValue,
                flags: digests.data ? [.dataDigest] : [],
                hlen: hlen,
                pdo: pdo,
                plen: plen
            ).encoded
            pdu.append(Data(count: 16 + ddgst))

            var whole = NVMeTCPDeframer(digests: digests, maxPDUBytes: 4096)
            whole.append(pdu)
            #expect(throws: NVMeTCPError.self) { _ = try whole.next() }

            var stepped = NVMeTCPDeframer(digests: digests, maxPDUBytes: 4096)
            stepped.append(pdu)
            #expect(throws: NVMeTCPError.self) { _ = try stepped.nextHead() }
        }
    }

    @Test("S-21: empty C2HDataPDU is refused")
    func emptyC2HDataRejected() {
        let raw = RawNVMeTCPPDU(type: .c2hData, psh: Data(count: 16), data: Data())
        #expect(throws: NVMeTCPError.self) { _ = try C2HDataPDU(raw: raw) }
    }

    @Test("S-23: DiscoveryLogEntry.tcpPort rejects port 0")
    func discoveryRejectsPortZero() throws {
        var entry = Data(count: DiscoveryLogEntry.size)
        entry.setU8(DiscoveryLogEntry.transportTCP, 0)
        entry.setU8(DiscoveryLogEntry.subtypeNVM, 2)
        entry.setSub(Data("0".utf8), 32)
        entry.setSub(Data("nqn.2026-08.test.example:disk0".utf8), 256)
        entry.setSub(Data("10.0.0.1".utf8), 512)
        let parsed = try DiscoveryLogEntry(data: entry)
        #expect(parsed.tcpPort == nil)
    }

    @Test("S-27: NVMeTracingTransport disables tracing and stops buffering on framing failure")
    func tracingTransportStopsBufferingOnDesync() async throws {
        final class Sink: @unchecked Sendable {
            private let lock = NSLock()
            var lines: [String] = []
            func append(_ s: String) { lock.lock(); lines.append(s); lock.unlock() }
        }
        struct NullTransport: ConnectionTransport {
            func send(_ data: Data) async throws {}
            func receive() async throws -> Data? { nil }
            func close() async {}
        }

        let sink = Sink()
        let transport = NVMeTracingTransport(NullTransport(), label: "nvme") { sink.append($0) }
        // Bogus header with HLEN=1 (< 8): must trigger framing-lost disable.
        let bad = NVMeTCPHeader(type: 0x05, flags: [], hlen: 1, pdo: 0, plen: 24).encoded
        try await transport.send(bad)
        try await transport.send(Data(repeating: 0xAA, count: 65536))
        #expect(sink.lines.contains { $0.contains("trace disabled") })
    }
}
