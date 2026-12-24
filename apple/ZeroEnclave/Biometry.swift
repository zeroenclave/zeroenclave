import LocalAuthentication
import SwiftUI

/// Face ID or Touch ID: the one place that decides which of the two this device is asked for.
/// Every text takes the name from here, every symbol the symbol.
nonisolated enum Biometry: Equatable {
    case faceID, touchID

    /// Fixed for a device, so it is read once. The type is set only after a policy was checked,
    /// and also when nothing is enrolled yet.
    static let current: Biometry = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return Biometry(context.biometryType)
    }()

    /// A device with neither gets the Face ID texts, which say that it is not available.
    init(_ type: LABiometryType) {
        self = type == .touchID ? .touchID : .faceID
    }

    /// Apple's name, the same in every language.
    var name: String {
        switch self {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        }
    }

    var symbol: String {
        switch self {
        case .faceID: "faceid"
        case .touchID: "touchid"
        }
    }

    /// Shown once after someone was added to or removed from the system's Face ID or Touch ID.
    var changedMessage: String {
        switch self {
        case .faceID: String(localized: "Face ID was turned off because the enrolled faces changed.")
        case .touchID: String(localized: "Touch ID was turned off because the enrolled fingerprints changed.")
        }
    }

    /// How the key behind it is kept, for the page "Encryption".
    var keyDetail: LocalizedStringKey {
        switch self {
        case .faceID:
            "Uses a key in the keychain of this device. The Secure Enclave releases it only for the enrolled faces. No passcode fallback."
        case .touchID:
            "Uses a key in the keychain of this device. The Secure Enclave releases it only for the enrolled fingerprints. No passcode fallback."
        }
    }
}
