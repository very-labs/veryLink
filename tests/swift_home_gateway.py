"""Run with the Swift and gateway build directories; use disposable identities."""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

swift, build = map(Path, sys.argv[1:])
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    nas, owner, admin, other = [root / n for n in ('nas', 'owner', 'admin', 'other')]
    gid, oid, aid, _ = subprocess.check_output(
        [build/'gateway_pair', nas, owner, admin, other], text=True).splitlines()
    policy = root/'policy'
    policy.write_text(f'home/mac/dsh {oid} 127.0.0.1 3091\n')
    # Substitute only the DNS-SD boundary. No test announcements on the LAN.
    stub = root/'lookup.c'
    stub.write_text('''#include <dispatch/dispatch.h>
#include <dns_sd.h>
#include <assert.h>
#include <string.h>
#include <arpa/inet.h>
static int started, live;
static DNSServiceGetAddrInfoReply reply;
static void *context;
DNSServiceErrorType DNSServiceGetAddrInfo(DNSServiceRef *out, DNSServiceFlags flags,
    uint32_t iface, DNSServiceProtocol proto, const char *name, DNSServiceGetAddrInfoReply cb, void *ctx) {
    assert(!live && !strcmp(name, "fixture.local.") && proto == kDNSServiceProtocol_IPv4);
    live = 1; ++started; reply = cb; context = ctx; *out = (DNSServiceRef)&live; return 0;
}
DNSServiceErrorType DNSServiceSetDispatchQueue(DNSServiceRef ref, dispatch_queue_t q) {
    assert(live && q == dispatch_get_main_queue()); return 0;
}
void DNSServiceRefDeallocate(DNSServiceRef ref) {
    assert(live && ref == (DNSServiceRef)&live); live = 0;
}
void checkLookup(int count, int active) {
    assert(started == count && live == active);
    if (!live) return;
    struct sockaddr_in a = {.sin_len = sizeof(a), .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    reply((DNSServiceRef)&live, kDNSServiceFlagsAdd, 0, 0, "fixture.local.",
          (struct sockaddr *)&a, 120, context);
}
''')
    obj = root/'lookup.o'
    subprocess.run(['clang', '-c', stub, '-o', obj], check=True)
    header = root/'lookup.h'
    header.write_text('void checkLookup(int count, int active);\n')
    src = root/'Check.swift'
    src.write_text('''import Foundation
import VeryLink
@main struct Check {
    @MainActor static func main() throws {
        let args = CommandLine.arguments
        let node = try LinkNode(home: args[1], bind: "0.0.0.0")
        defer { node.close() }
        try node.setActivity(.background)
        try node.setNetwork(.init(.cellular))
        try node.configureHomeGateway(deviceID: args[2], host: "fixture.local", tcpPort: UInt16(args[3])!)
        try node.setNetwork(.init(.wifi))
        checkLookup(0, 0)
        try node.setActivity(.resume)
        checkLookup(1, 1)
        // An untrusted mDNS answer must not redirect us to the loopback daemon.
        for _ in 0..<50 {
            let events = try node.poll()
            precondition(!events.contains { $0.kind == .connected })
            Thread.sleep(forTimeInterval: 0.001)
        }
        try node.setActivity(.background)
        checkLookup(1, 0)
        try node.setActivity(.resume)
        checkLookup(2, 1)
        try node.setNetwork(.init(.cellular))
        checkLookup(2, 0)
        try node.setActivity(.background)
        try node.configureHomeGateway(deviceID: args[2], host: "127.0.0.1", tcpPort: UInt16(args[3])!)
        for round in 1...2 {
            try node.setNetwork(.init(.wifi))
            try node.setActivity(.resume)
            let start = ContinuousClock.now
            var sent = false, done = false
            while start.duration(to: .now) < .seconds(4) {
                _ = try node.poll()
                if let s = node.homeGatewaySession {
                    if !sent { try s.send(type: 0x66, bytes: Array("LIST 1".utf8)); sent = true }
                    if let msg = try s.receive() {
                        // No publisher is running, so the directory must be empty.
                        precondition(msg.type == 0x67 && msg.bytes == Array("END".utf8))
                        print("vlinkd LIST", round, "END", start.duration(to: .now))
                        done = true; break
                    }
                }
                Thread.sleep(forTimeInterval: 0.001)
            }
            precondition(done, "no gateway reply")
            try node.setActivity(.background)
            try node.setNetwork(.init(.cellular))
            precondition(node.homeGatewaySession == nil)
            _ = try node.poll()
        }
    }
}
''')
    exe = root/'check'
    subprocess.run(['swiftc', '-swift-version', '6', '-I', 'bindings/swift/CVeryLink', '-I', swift,
                    '-import-objc-header', header, '-parse-as-library', src, obj,
                    swift/'libVeryLink.a', swift/'libvlink_core.a', '-o', exe], check=True)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = str(sock.getsockname()[1])
    with subprocess.Popen([build/'vlinkd', nas, '127.0.0.1', port, aid, policy, '90'],
                          stdout=subprocess.PIPE, text=True) as server:
        try:
            assert server.stdout.readline().startswith('READY')
            subprocess.run([exe, admin, gid, port], timeout=12, check=True)
        finally:
            server.terminate()
