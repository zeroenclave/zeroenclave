import Foundation

/// Suggests master passwords: easy everyday words in the language of the app, joined by hyphens,
/// which nobody misses or mistypes as they can spaces.
/// Plain a-z only, so they can be typed on any keyboard. The lists are short to keep the words
/// easy; five words make up for that with more than 50 bits.
struct PassphraseGenerator: Sendable {
    static let wordCount = 5
    static let separator = "-"
    /// Languages with a list of their own; every other one gets English.
    static let languages = ["en", "de", "es", "fr"]

    /// The generator for the language the app runs in.
    static let current = PassphraseGenerator(language: Bundle.main.preferredLocalizations.first ?? "en")

    let words: [String]

    init(words: [String]) { self.words = words }

    /// Reads the list from the app bundle; source and license are in each file.
    init(language: String) {
        let code = Locale(identifier: language).language.languageCode?.identifier ?? "en"
        let name = "passphrase-words-" + (Self.languages.contains(code) ? code : "en")
        guard let url = Bundle.main.url(forResource: name, withExtension: "txt"),
            let text = try? String(contentsOf: url, encoding: .utf8)
        else { preconditionFailure("\(name).txt is missing from the app bundle") }
        words = text.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("#") }.map(String.init)
    }

    /// Bits of a phrase of distinct words, each order counted.
    var entropyBits: Double {
        (0..<Self.wordCount).reduce(0) { $0 + log2(Double(words.count - $1)) }
    }

    /// `SystemRandomNumberGenerator` is cryptographically secure on Apple platforms. A phrase the
    /// policy rejects is drawn again as a whole, so the words stay independent.
    func suggestion() -> String {
        var generator = SystemRandomNumberGenerator()
        return suggestion(using: &generator)
    }

    func suggestion(
        using generator: inout some RandomNumberGenerator, policy: PasswordPolicy = PasswordPolicy(relaxed: false)
    ) -> String {
        precondition(words.count >= Self.wordCount)
        while true {
            let phrase = draw(using: &generator).joined(separator: Self.separator)
            if policy.evaluate(phrase).isAcceptable { return phrase }
        }
    }

    /// Distinct words, every one drawn uniformly from those not used yet.
    func draw(using generator: inout some RandomNumberGenerator) -> [String] {
        var picked: [String] = []
        while picked.count < Self.wordCount {
            let word = words[Int.random(in: words.indices, using: &generator)]
            if !picked.contains(word) { picked.append(word) }
        }
        return picked
    }
}
