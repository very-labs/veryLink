import Foundation

// No URL loading: feed the actual NasTV playlist transformer bytes fetched by the test.
@main enum TVBoxCodec {
    static func main() throws {
        let base = URL(string: CommandLine.arguments[1])!
        let playlist = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
        let proxy = "http://[::1]:1"
        let result = HLSRewrite.rewrite(playlist, base: base, listId: "test", proxy: proxy)
        let local = HLSRewrite.localize(playlist, base: base)
        let output: [String: Any] = [
            "rewritten": result?.text ?? "", "master": result?.isMaster ?? false,
            "segments": result?.segments.map(\.absoluteString) ?? [],
            "files": local?.files.map { [$0.url.absoluteString, $0.name] } ?? [],
            "absolute": HLSRewrite.absolutize(playlist, base: base)
        ]
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: output))
    }
}
