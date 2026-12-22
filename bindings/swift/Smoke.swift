import Foundation
import VeryLink

@main struct Smoke {
    @MainActor static func main() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let b = try LinkNode(home: root.appendingPathComponent("b").path)
        let port = b.udpPort
        let a = try LinkNode(home: root.appendingPathComponent("a").path, tcpPort: port, acceptIncoming: true)
        defer { b.close(); a.close() }
        let id = a.deviceID!
        try b.setActivity(.interactive)
        for round in 0..<2 {
            let target: LinkNode.Target = round == 0 ? .pairing(try a.pairingText()) : .device(id, udpPort: a.udpPort)
            let caller = try b.dial(target, host: "127.0.0.1", timeoutMS: 2500)
            var incoming: LinkSession?
            var connected = false
            var paired = false
            var ready = false
            let deadline = ProcessInfo.processInfo.systemUptime + 4
            func step() throws {
                precondition(ProcessInfo.processInfo.systemUptime < deadline, "loopback timeout")
                for e in try a.poll() {
                    if e.kind == .connected && e.incoming { incoming = e.session }
                    if e.kind == .message { ready = true }
                }
                for e in try b.poll() {
                    if e.kind == .connected {
                        precondition(!e.incoming && e.session.isSameSession(as: caller))
                        connected = true
                    }
                    if e.kind == .paired { paired = true }
                }
                Thread.sleep(forTimeInterval: 0.001)
            }
            while !connected || incoming == nil { try step() }
            precondition(paired == (round == 0))
            while try !caller.pathQuality().contains(where: { $0.active && $0.warm }) { try step() }
            try b.setActivity(.background)
            try b.setActivity(.resume)
            let stale = try caller.pathQuality()
            precondition(stale.allSatisfy { !$0.warm && $0.ageMS == nil })
            while try !caller.pathQuality().contains(where: { $0.active && $0.warm }) { try step() }
            let payload = (0..<8193).map { UInt8(truncatingIfNeeded: $0) }
            try b.setNetwork(.init(.wifi))
            try caller.send(type: 0x21, bytes: [])
            try b.setNetwork(.init(.offline))
            try b.setNetwork(.init(.cellular, constrained: true))
            while try !caller.pathQuality().contains(where: { $0.active && $0.warm }) { try step() }
            try b.setNetwork(.init(.cellular, constrained: true))
            let unchanged = try caller.pathQuality()
            precondition(unchanged.contains { $0.warm })
            try b.setNetwork(.init(.wifi))
            try caller.send(type: 0x22, bytes: payload)
            var received = 0
            while received < 2 {
                try step()
                while let msg = try incoming!.receive() {
                    precondition(ready)
                    if received == 0 { precondition(msg.type == 0x21 && msg.bytes.isEmpty) }
                    else { precondition(msg.type == 0x22 && msg.bytes == payload) }
                    received += 1
                }
            }
            precondition(received == 2)
            if round == 0 {
                caller.close()
                let closed = try b.poll().filter { $0.kind == .disconnected }
                precondition(closed.count == 1 && closed[0].reason != nil && closed[0].error != nil)
                incoming!.close()
                _ = try a.poll()
            } else {
                try b.setActivity(.background)
                try b.setNetwork(.init(.cellular))
                for host in ["a.b.local", "bad-.local", "example.com", "8.8.8.8"] {
                    do {
                        try b.configureHomeGateway(deviceID: id, host: host, tcpPort: port)
                        preconditionFailure("invalid candidate accepted")
                    } catch is LinkError {}
                }
                try b.configureHomeGateway(deviceID: id, host: "nas.local", tcpPort: port)
                try b.setGatewayFallback(caller)
                let other = try LinkNode(home: root.appendingPathComponent("other").path, acceptIncoming: true)
                defer { other.close() }
                let wrong = try b.dial(.pairing(try other.pairingText()), host: "127.0.0.1", timeoutMS: 1500)
                var established = false
                while !established {
                    precondition(ProcessInfo.processInfo.systemUptime < deadline, "second pairing timeout")
                    _ = try other.poll()
                    _ = try a.poll()
                    established = try b.poll().contains { $0.kind == .connected && $0.session.isSameSession(as: wrong) }
                    Thread.sleep(forTimeInterval: 0.001)
                }
                do {
                    try b.setGatewayFallback(wrong)
                    preconditionFailure("different paired identity accepted as fallback")
                } catch is LinkError {}
                wrong.close()
                do {
                    try b.setGatewayFallback(incoming)
                    preconditionFailure("foreign node session accepted")
                } catch is LinkError {}
                precondition(b.gatewayRoute == nil)
                try b.setNetwork(.init(.wifi))
                precondition(b.gatewayRoute == nil)
                try b.configureHomeGateway(deviceID: id, host: "127.0.0.1", tcpPort: port)
                try b.setActivity(.resume)
                var local: LinkSession?
                func pumpHome() throws {
                    precondition(ProcessInfo.processInfo.systemUptime < deadline, "LAN handshake timeout")
                    for e in try a.poll() where e.kind == .connected { local = e.session }
                    _ = try b.poll()
                    Thread.sleep(forTimeInterval: 0.001)
                }
                while b.homeGatewaySession == nil || local == nil { try pumpHome() }
                precondition(b.gatewayRoute?.route == .lan)
                let lan = b.homeGatewaySession!
                try lan.send(type: 0x66, bytes: [65])
                while true {
                    try pumpHome()
                    if let msg = try local!.receive() {
                        precondition(msg.type == 0x66 && msg.bytes == [65]); break
                    }
                }
                try b.setActivity(.background)
                try b.setNetwork(.init(.cellular))
                try b.setActivity(.resume)
                precondition(b.homeGatewaySession == nil)
                while b.gatewayRoute == nil { try pumpHome() }
                precondition(b.gatewayRoute?.route == .remote && b.gatewayRoute!.session.isSameSession(as: caller))
                try b.gatewayRoute!.session.send(type: 0x66, bytes: [66])
                while true {
                    try pumpHome()
                    if let msg = try incoming!.receive() {
                        precondition(msg.type == 0x66 && msg.bytes == [66]); break
                    }
                }
                try b.setNetwork(.init(.wifi))
                while b.homeGatewaySession == nil { try pumpHome() }
                precondition(b.gatewayRoute?.route == .lan)
                precondition(!b.homeGatewaySession!.isSameSession(as: lan))
                b.clearHomeGateway()
                precondition(b.gatewayRoute == nil)
                b.close()
                do {
                    try caller.send(type: 0x21, bytes: [1])
                    preconditionFailure("stale session accepted a send")
                } catch let error as LinkError { precondition(error.code == -5) }
            }
        }
        print("Swift: paired, reconnected, verified binary/empty messages and node teardown")
    }
}
