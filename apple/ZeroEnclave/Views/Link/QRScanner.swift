@preconcurrency import AVFoundation
import SwiftUI

#if ZE_LINK

/// Live camera that reports QR codes. Stops after the first one that `accept` takes.
struct QRScanner: UIViewRepresentable {
    /// True ends the scan; false goes on looking, e.g. for a code that is none of ours.
    let accept: (String) -> Bool

    func makeCoordinator() -> Coordinator { Coordinator(accept: accept) }

    func makeUIView(context: Context) -> Preview {
        let view = Preview()
        context.coordinator.start(in: view)
        return view
    }

    func updateUIView(_ view: Preview, context: Context) {
        context.coordinator.accept = accept
    }

    static func dismantleUIView(_ view: Preview, coordinator: Coordinator) {
        coordinator.stop()
    }

    final class Preview: UIView {
        override static var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var preview: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }

    @MainActor final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        var accept: (String) -> Bool
        private let session = AVCaptureSession()
        private let queue = DispatchQueue(label: "qr-scanner")
        private var finished = false

        init(accept: @escaping (String) -> Bool) {
            self.accept = accept
        }

        func start(in view: Preview) {
            let output = AVCaptureMetadataOutput()
            guard let camera = AVCaptureDevice.default(for: .video),
                let input = try? AVCaptureDeviceInput(device: camera), session.canAddInput(input)
            else { return }
            session.addInput(input)
            guard session.canAddOutput(output) else { return }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
            view.preview.session = session
            view.preview.videoGravity = .resizeAspectFill
            queue.async { [session] in session.startRunning() }
        }

        func stop() {
            queue.async { [session] in session.stopRunning() }
        }

        nonisolated func metadataOutput(
            _ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            let texts = objects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
            MainActor.assumeIsolated {
                guard !finished, texts.contains(where: { accept($0) }) else { return }
                finished = true
                stop()
            }
        }
    }
}

#endif
