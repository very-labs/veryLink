#if os(macOS)
import Foundation
import CoreImage

public enum CombinedQR {
    /// Explicit local composition only. Never POST the DSH credential to the console.
    public static func make(invitation: String, dsh: String) throws -> CGImage {
        guard let invite = try VeryPassInvite.parse(invitation), invite.dshURL == nil,
              var fields = try JSONSerialization.jsonObject(with: Data(invitation.utf8)) as? [String: Any]
        else { throw VeryPassError.invalid }
        fields["dsh"] = dsh
        let data = try JSONSerialization.data(withJSONObject: fields, options: [.withoutEscapingSlashes, .sortedKeys])
        guard let combined = try VeryPassInvite.parse(String(decoding: data, as: UTF8.self)),
              combined.dshURL == dsh, let filter = CIFilter(name: "CIQRCodeGenerator") else { throw VeryPassError.invalid }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let code = filter.outputImage else { throw VeryPassError.invalid }
        let padded = code.composited(over: CIImage(color: .white)).cropped(to: code.extent.insetBy(dx: -4, dy: -4))
        let scaled = padded.transformed(by: .init(scaleX: 8, y: 8))
        guard let image = CIContext().createCGImage(scaled, from: scaled.extent) else { throw VeryPassError.invalid }
        return image
    }
}
#endif
