import Foundation
import LocalAuthentication
import Testing
import UIKit

@testable import ZeroEnclave

struct BiometryTests {
    @Test func namesWhatTheDeviceHas() {
        #expect(Biometry(.faceID).name == "Face ID")
        #expect(Biometry(.touchID).name == "Touch ID")
        // A device with neither keeps the Face ID texts.
        #expect(Biometry(.none).name == "Face ID")
    }

    @Test(arguments: [LABiometryType.faceID, .touchID])
    func symbolExists(_ type: LABiometryType) {
        #expect(UIImage(systemName: Biometry(type).symbol) != nil)
        #expect(Biometry(type).symbol == (type == .touchID ? "touchid" : "faceid"))
    }

    /// Only the two texts about faces and fingerprints name one of the two; all others take the name.
    @Test(arguments: ["en", "de", "es", "fr"])
    func noTextNamesFaceIDForAll(_ language: String) throws {
        let path = try #require(Bundle.main.path(forResource: language, ofType: "lproj"))
        let table = try #require(NSDictionary(contentsOfFile: path + "/Localizable.strings") as? [String: String])
        let named = table.filter { ($0.key + $0.value).contains("Face ID") }.keys
        #expect(named.allSatisfy { $0.contains("enrolled faces") })
        #expect(table["Unlock with %@"]?.contains("%@") == true || language == "en")
        #expect(!table.values.contains { $0.localizedCaseInsensitiveContains("biometr") || $0.contains("biométr") })
    }
}
