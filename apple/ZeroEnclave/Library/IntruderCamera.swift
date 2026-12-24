import AVFoundation
import CoreImage
import UIKit
import ZeroEnclaveCore

/// Takes one front-camera frame for an intruder photo: no preview, no shutter sound, no flash,
/// memory only. Never asks for camera access; it runs only if access was granted in Settings.
/// iOS shows its camera indicator while the session runs.
final class IntruderCamera: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    /// Frames skipped so exposure and focus can settle (about half a second).
    private static let warmUpFrames = 12
    private static let maxSide: CGFloat = 1280
    private static let timeout: TimeInterval = 4

    static var isAuthorized: Bool { AVCaptureDevice.authorizationStatus(for: .video) == .authorized }
    static var isDenied: Bool {
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        return status == .denied || status == .restricted
    }

    static func requestAccess() async -> Bool { await AVCaptureDevice.requestAccess(for: .video) }

    /// JPEG of the front camera, or nil without access or camera.
    static func capture() async -> Data? {
        guard isAuthorized else { return nil }
        if let data = await IntruderCamera().run() { return data }
        // Right after a Face ID prompt the front camera can still be busy: one more try.
        try? await Task.sleep(for: .seconds(1))
        return await IntruderCamera().run()
    }

    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "com.zeroenclave.intruder-camera")
    /// Accessed only on `queue`.
    private var continuation: CheckedContinuation<Data?, Never>?
    private var frames = 0

    private func run() async -> Data? {
        await withCheckedContinuation { continuation in
            queue.async {
                self.continuation = continuation
                guard self.configure() else { return self.finish(nil) }
                self.session.startRunning()
                self.queue.asyncAfter(deadline: .now() + Self.timeout) { self.finish(nil) }
            }
        }
    }

    private func configure() -> Bool {
        guard
            let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front),
            let input = try? AVCaptureDeviceInput(device: device)
        else { return false }
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        session.sessionPreset = .hd1280x720
        let output = AVCaptureVideoDataOutput()
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: queue)
        guard session.canAddInput(input), session.canAddOutput(output) else { return false }
        session.addInput(input)
        session.addOutput(output)
        if let connection = output.connection(with: .video) {
            if connection.isVideoRotationAngleSupported(90) { connection.videoRotationAngle = 90 }
            if connection.isVideoMirroringSupported {
                connection.automaticallyAdjustsVideoMirroring = false
                connection.isVideoMirrored = true
            }
        }
        return true
    }

    func captureOutput(
        _ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection
    ) {
        guard continuation != nil else { return }
        frames += 1
        guard frames > Self.warmUpFrames, let pixels = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        finish(Self.jpeg(from: CIImage(cvPixelBuffer: pixels)))
    }

    /// Runs on `queue`; the first call wins.
    private func finish(_ data: Data?) {
        guard let continuation else { return }
        self.continuation = nil
        session.stopRunning()
        continuation.resume(returning: data)
    }

    private static func jpeg(from image: CIImage) -> Data? {
        let scale = min(1, maxSide / max(image.extent.width, image.extent.height))
        let scaled = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg).jpegData(compressionQuality: 0.7)
    }
}

extension IntruderAttempt {
    /// Name in the vault format (`meta.attempt`).
    var coreName: String {
        switch self {
        case .password: "password"
        case .recovery: "recovery"
        case .pin: "pin"
        case .biometric: "biometric"
        }
    }

    init?(coreName: String) {
        switch coreName {
        case "password": self = .password
        case "recovery": self = .recovery
        case "pin": self = .pin
        case "biometric": self = .biometric
        default: return nil
        }
    }

    /// "Wrong PIN" and the like, for lists and details.
    var title: LocalizedStringResource {
        switch self {
        case .password: "Wrong master password"
        case .recovery: "Wrong recovery key"
        case .pin: "Wrong PIN"
        case .biometric: "\(Biometry.current.name) failed twice"
        }
    }

    /// What the app did after the attempt; nil if nothing changed.
    var consequence: LocalizedStringResource? {
        switch self {
        case .pin: "PIN and \(Biometry.current.name) off until you enter the master password"
        case .biometric: "\(Biometry.current.name) off until you enter the master password"
        case .password, .recovery: nil
        }
    }
}
