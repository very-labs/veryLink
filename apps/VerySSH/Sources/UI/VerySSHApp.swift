import SwiftUI

@main
struct VerySSHApp: App {
    @State private var hostStore = HostStore()

    var body: some Scene {
        WindowGroup {
            HostListView(store: hostStore)
        }
    }
}
