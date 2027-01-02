import Foundation

/// Pure ANSI / control-key byte translator for mobile SSH accessory keyboard bars.
public enum TerminalKeyMapper {
    public static func ctrlByte(for char: Character) -> UInt8? {
        guard let ascii = char.asciiValue else { return nil }
        switch ascii {
        case 0x40...0x5F: return ascii - 0x40 // '@', 'A'..'Z', '[', '\', ']', '^', '_'
        case 0x61...0x7A: return ascii - 0x60 // 'a'..'z'
        default: return nil
        }
    }

    public static func applyCtrlModifier(to data: Data) -> Data {
        guard data.count == 1, let byte = data.first else { return data }
        let scalar = UnicodeScalar(byte)
        if let mapped = ctrlByte(for: Character(scalar)) {
            return Data([mapped])
        }
        return data
    }

    public static let escapeSequence = Data([0x1B])
    public static let tabSequence = Data([0x09])
    public static let arrowUp = Data([0x1B, 0x5B, 0x41])
    public static let arrowDown = Data([0x1B, 0x5B, 0x42])
    public static let arrowRight = Data([0x1B, 0x5B, 0x43])
    public static let arrowLeft = Data([0x1B, 0x5B, 0x44])
    public static let ctrlC = Data([0x03])
    public static let ctrlD = Data([0x04])
    public static let ctrlL = Data([0x0C])
}
