import Foundation
import Observation

@MainActor
@Observable
public final class HostStore {
    public private(set) var hosts: [SSHHostProfile] = []
    private let fileURL: URL

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("VerySSH", isDirectory: true)
            try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
            self.fileURL = base.appendingPathComponent("hosts.json")
        }
        load()
    }

    public func load() {
        guard let data = try? Data(contentsOf: fileURL),
              let decoded = try? JSONDecoder().decode([SSHHostProfile].self, from: data) else {
            hosts = []
            return
        }
        hosts = decoded
    }

    public func upsert(_ profile: SSHHostProfile) {
        if let idx = hosts.firstIndex(where: { $0.id == profile.id }) {
            hosts[idx] = profile
        } else {
            hosts.append(profile)
        }
        save()
    }

    public func delete(id: UUID) {
        hosts.removeAll { $0.id == id }
        SSHKeyStore.deletePassword(for: id)
        save()
    }

    private func save() {
        guard let data = try? JSONEncoder().encode(hosts) else { return }
        try? data.write(to: fileURL, options: .atomic)
    }
}
