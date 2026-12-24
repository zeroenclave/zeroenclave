import Foundation
import Testing

@testable import ZeroEnclave

struct PassphraseGeneratorTests {
    @Test(arguments: PassphraseGenerator.languages)
    func wordListIsCleanAndLargeEnough(language: String) {
        let generator = PassphraseGenerator(language: language)
        #expect(Set(generator.words).count == generator.words.count)
        #expect(generator.words.allSatisfy { $0.wholeMatch(of: /[a-z]{3,8}/) != nil })
        #expect(generator.entropyBits > 50)
    }

    @Test(arguments: PassphraseGenerator.languages)
    func suggestionsAreDistinctWordsAndPassThePolicy(language: String) {
        let generator = PassphraseGenerator(language: language)
        let policy = PasswordPolicy(relaxed: false)
        let known = Set(generator.words)
        var seen = Set<String>()
        for _ in 0..<300 {
            let phrase = generator.suggestion()
            let words = phrase.split(separator: PassphraseGenerator.separator).map(String.init)
            #expect(words.count == PassphraseGenerator.wordCount)
            // lampe-wolke-treppe-birne-zaun: nothing but words and hyphens.
            #expect(phrase.wholeMatch(of: /[a-z]+(-[a-z]+){4}/) != nil)
            #expect(Set(words).count == words.count)
            #expect(known.isSuperset(of: words))
            #expect(policy.evaluate(phrase).isAcceptable)
            seen.insert(phrase)
        }
        #expect(seen.count == 300)
    }

    /// Drawn without the redraw: the word list of common passwords turns no suggestion down.
    @Test(arguments: PassphraseGenerator.languages)
    func everyDrawnPhrasePassesTheStrengthCheck(language: String) {
        let generator = PassphraseGenerator(language: language)
        let policy = PasswordPolicy(relaxed: false)
        var random = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            let phrase = generator.draw(using: &random).joined(separator: PassphraseGenerator.separator)
            #expect(policy.evaluate(phrase).isAcceptable)
        }
    }

    @Test func followsTheLanguageAndFallsBackToEnglish() {
        let lists = PassphraseGenerator.languages.map { PassphraseGenerator(language: $0).words }
        #expect(Set(lists).count == PassphraseGenerator.languages.count)
        #expect(PassphraseGenerator(language: "de-AT").words == PassphraseGenerator(language: "de").words)
        #expect(PassphraseGenerator(language: "it").words == PassphraseGenerator(language: "en").words)
    }

    /// Chi-square over a small list: every word is equally likely in every position.
    @Test func drawsUniformly() {
        let words = (0..<16).map { "word\($0)" }
        let generator = PassphraseGenerator(words: words)
        var random = SeededGenerator(state: 42)
        let rounds = 32_000
        var counts = Array(repeating: [String: Int](), count: PassphraseGenerator.wordCount)
        for _ in 0..<rounds {
            let drawn = generator.draw(using: &random)
            #expect(Set(drawn).count == drawn.count)
            for (position, word) in drawn.enumerated() { counts[position][word, default: 0] += 1 }
        }
        let expected = Double(rounds) / Double(words.count)
        for position in counts {
            let chiSquare = words.reduce(0.0) { $0 + pow(Double(position[$1] ?? 0) - expected, 2) / expected }
            // 15 degrees of freedom, p = 0.0001.
            #expect(chiSquare < 44.3)
        }
    }

    /// A phrase the policy turns down is replaced as a whole.
    @Test func redrawsRejectedPhrases() {
        let generator = PassphraseGenerator(words: ["aax", "bbx", "ccx", "ddx", "eex", "ffx"])
        let policy = PasswordPolicy(scorer: { $0.hasPrefix("aa") ? 0 : 4 }, relaxed: false)
        var random = SeededGenerator(state: 7)
        for _ in 0..<50 {
            #expect(!generator.suggestion(using: &random, policy: policy).hasPrefix("aa"))
        }
    }
}

@MainActor
struct PassphraseFieldTests {
    @Test func twoSpacesNeverBecomeAPeriod() {
        #expect(PassphraseField.undoingPeriodShortcut(from: "abend ", to: "abend. ") == "abend  ")
        #expect(PassphraseField.undoingPeriodShortcut(from: "abend", to: "abend.") == nil)
        #expect(PassphraseField.undoingPeriodShortcut(from: "abend.", to: "abend. ") == nil)
        #expect(PassphraseField.undoingPeriodShortcut(from: "abend ", to: "abend  ") == nil)
        #expect(PassphraseField.undoingPeriodShortcut(from: "", to: "a. ") == nil)
    }
}

extension PassphraseFieldTests {
    @Test func pastingDropsOnlyLineBreaksAtTheEnds() {
        #expect(PassphraseField.pasted("\r\nabend garten\n") == "abend garten")
        #expect(PassphraseField.pasted(" abend  garten ") == " abend  garten ")
        #expect(PassphraseField.pasted("abend\ngarten") == "abend\ngarten")
        #expect(PassphraseField.pasted("\n").isEmpty)
    }
}

struct PasswordHintTests {
    private func hint(_ length: Int, score: UInt8, relaxed: Bool = false) -> PasswordHint? {
        PasswordHint(
            PasswordPolicy(scorer: { _ in score }, relaxed: relaxed).evaluate(String(repeating: "a", count: length)))
    }

    @Test func saysWhatIsMissing() {
        #expect(hint(0, score: 0) == nil)
        #expect(hint(8, score: 1) == .moreCharacters(4))
        #expect(hint(11, score: 4) == .moreCharacters(1))
        #expect(hint(12, score: 2) == .anotherWord)
        #expect(hint(12, score: 3) == nil)
    }

    @Test func showsTheRealRulesInTheDevApp() {
        #expect(hint(8, score: 1, relaxed: true) == .moreCharacters(4))
    }
}

/// Deterministic source for the statistics test; never used for real passphrases.
private struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
