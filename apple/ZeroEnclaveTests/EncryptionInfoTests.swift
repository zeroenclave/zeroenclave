import SwiftUI
import Testing

@testable import ZeroEnclave

@MainActor
struct EncryptionInfoTests {
    @Test func linkLeadsToThePageInTheLanguage() {
        let url = { AboutView.Site.cryptography(language: $0).absoluteString }
        #expect(url("de") == "https://zeroenclave.com/de/kryptografie")
        #expect(url("en") == "https://zeroenclave.com/en/cryptography")
    }

    /// The scheme stays as wide as the page and grows downwards: with large text the ways in stand
    /// on top of each other.
    @Test(arguments: ["en", "de", "es", "fr"]) func schemeFitsEveryWidth(language: String) throws {
        func height(_ width: CGFloat, _ size: DynamicTypeSize) throws -> CGFloat {
            let view = KeySchema().frame(width: width)
                .environment(\.dynamicTypeSize, size).environment(\.locale, Locale(identifier: language))
            let image = try #require(ImageRenderer(content: view).uiImage)
            #expect(image.size.width == width)
            return image.size.height
        }
        let normal = try height(330, .large)
        #expect(try height(330, .accessibility3) > normal * 1.4)
        #expect(try height(240, .large) > normal)
    }
}
