import Foundation
import Testing
import UIKit

@testable import ZeroEnclave

struct PasswordPolicyTests {
    private func policy(score: UInt8) -> PasswordPolicy {
        PasswordPolicy(scorer: { _ in score }, relaxed: false)
    }

    @Test func requiresLengthAndScore() {
        #expect(policy(score: 4).evaluate("short").isAcceptable == false)
        #expect(policy(score: 2).evaluate(String(repeating: "a", count: 20)).isAcceptable == false)
        #expect(policy(score: 3).evaluate(String(repeating: "a", count: 12)).isAcceptable)
        #expect(policy(score: 3).evaluate(String(repeating: "a", count: 11)).isAcceptable == false)
    }

    @Test func relaxedPolicyOnlyNeedsSomeCharacters() {
        let dev = PasswordPolicy(scorer: { _ in 0 }, relaxed: true)
        #expect(dev.evaluate("1234").isAcceptable)
        #expect(!dev.evaluate("").isAcceptable)
        #expect(!dev.canContinue(password: "1234", confirmation: "1235"))
    }

    @Test func confirmationMustMatch() {
        let pw = String(repeating: "a", count: 14)
        #expect(policy(score: 4).canContinue(password: pw, confirmation: pw))
        #expect(!policy(score: 4).canContinue(password: pw, confirmation: pw + "b"))
    }

    @Test func realScorerRejectsCommonPassword() {
        let weak = PasswordPolicy(relaxed: false).evaluate("passwordpassword")
        #expect(!weak.isAcceptable)
        for common in ["Passwort1234!", "ichliebedich123", "teamomucho123", "Jetaime12345!"] {
            #expect(!PasswordPolicy(relaxed: false).evaluate(common).isAcceptable)
        }
        let strong = PasswordPolicy(relaxed: false).evaluate("glacier lantern velvet orchard mosaic")
        #expect(strong.isAcceptable)
    }
}

struct PasswordRequirementsTests {
    private func requirements(_ password: String, _ confirmation: String, score: UInt8) -> PasswordRequirements {
        PasswordRequirements(
            password: password, confirmation: confirmation, policy: PasswordPolicy(scorer: { _ in score }, relaxed: false))
    }

    @Test func tracksEachRule() {
        let long = String(repeating: "a", count: 12)
        let empty = requirements("", "", score: 0)
        #expect(!empty.hasMinLength && !empty.isStrongEnough && !empty.matches)
        let short = requirements("abc", "abc", score: 4)
        #expect(!short.hasMinLength && short.isStrongEnough && short.matches)
        let weak = requirements(long, "", score: 2)
        #expect(weak.hasMinLength && !weak.isStrongEnough && !weak.matches)
        #expect(!requirements(long, long + "b", score: 4).matches)
    }

    @Test func allMetEqualsPolicyCanContinue() {
        let long = String(repeating: "a", count: 12)
        for score: UInt8 in [0, 2, 3, 4] {
            for (password, confirmation) in [(long, long), (long, ""), ("abc", "abc"), (long, long + "b")] {
                let policy = PasswordPolicy(scorer: { _ in score }, relaxed: false)
                #expect(
                    requirements(password, confirmation, score: score).allMet
                        == policy.canContinue(password: password, confirmation: confirmation))
            }
        }
    }
}

struct UnlockThrottleTests {
    @Test func noDelayForFirstFailures() {
        var throttle = UnlockThrottle()
        let now = Date(timeIntervalSince1970: 1_000)
        for _ in 0..<4 { throttle.recordFailure(now: now) }
        #expect(throttle.remaining(now: now) == 0)
    }

    @Test func delayGrowsAndIsCapped() {
        #expect(UnlockThrottle.delay(afterFailures: 5) == 5)
        #expect(UnlockThrottle.delay(afterFailures: 6) == 10)
        #expect(UnlockThrottle.delay(afterFailures: 7) == 20)
        #expect(UnlockThrottle.delay(afterFailures: 100) == UnlockThrottle.maxDelay)
    }

    @Test func blocksUntilDelayPassedAndResets() {
        var throttle = UnlockThrottle()
        let now = Date(timeIntervalSince1970: 1_000)
        for _ in 0..<5 { throttle.recordFailure(now: now) }
        #expect(throttle.remaining(now: now) == 5)
        #expect(throttle.remaining(now: now.addingTimeInterval(6)) == 0)
        throttle.reset()
        #expect(throttle.failures == 0 && throttle.remaining(now: now) == 0)
    }
}

@MainActor
struct RecoveryKeyCopyTests {
    @Test func copiesKeyToPasteboard() throws {
        let pasteboard = try #require(UIPasteboard(name: .init("ze-test-\(UUID().uuidString)"), create: true))
        defer { UIPasteboard.remove(withName: pasteboard.name) }
        RecoveryKeyView.copyToClipboard("ABCD-EFGH", pasteboard: pasteboard)
        #expect(pasteboard.string == "ABCD-EFGH")
        #expect(RecoveryKeyView.clipboardLifetime <= 120)
    }
}

struct RecoveryKeyActionTests {
    /// The clipboard is emptied after two minutes: a copied key is not a saved one.
    @Test(arguments: [true, false])
    func copyingNeverConfirmsAndLaterStays(offersSaving: Bool) {
        #expect(!RecoveryKeyAction.copy.confirms && !RecoveryKeyAction.later.confirms)
        for copied in [false, true] {
            let offered = RecoveryKeyAction.offered(copied: copied, offersSaving: offersSaving)
            #expect(offered.contains(.copy) && offered.contains(.later))
            #expect(offered.filter(\.confirms).count == 1)
            #expect(offered.contains(RecoveryKeyAction.main(copied: copied, offersSaving: offersSaving)))
        }
        #expect(RecoveryKeyAction.main(copied: true, offersSaving: offersSaving) == .savedCopy)
        #expect(!RecoveryKeyAction.main(copied: false, offersSaving: offersSaving).confirms)
    }
}

struct LargeTextTests {
    @Test func longTitlesBreakWithAHyphen() {
        let title = "Wiederherstellungsschlüssel"
        let broken = RecoveryKeyView.hyphenated(title, language: "de")
        #expect(broken.contains("\u{AD}"))
        #expect(broken.replacingOccurrences(of: "\u{AD}", with: "") == title)
    }

    @Test func textButtonsAreAtLeast44PointsHigh() {
        let small = TapArea().path(in: CGRect(x: 0, y: 0, width: 120, height: 20)).boundingRect
        #expect(small.height == 44 && small.width == 120 && small.midY == 10)
        let large = CGRect(x: 0, y: 0, width: 120, height: 60)
        #expect(TapArea().path(in: large).boundingRect == large)
    }
}

struct DuressSetupGateTests {
    private func gate(score: UInt8) -> DuressSetupGate {
        DuressSetupGate(policy: PasswordPolicy(scorer: { _ in score }, relaxed: false))
    }

    private func canSet(_ gate: DuressSetupGate, _ password: String, _ confirmation: String? = nil) -> Bool {
        gate.canSet(
            password: password, confirmation: confirmation ?? password,
            isWorking: false, entitled: true)
    }

    @Test func requiresLengthAndScore() {
        let long = String(repeating: "a", count: 12)
        #expect(canSet(gate(score: 3), long))
        #expect(!canSet(gate(score: 4), String(repeating: "a", count: 11)))
        #expect(!canSet(gate(score: 2), long))
        #expect(!canSet(gate(score: 4), ""))
    }

    @Test func requiresMatchAndEntitlement() {
        let long = String(repeating: "a", count: 14)
        #expect(!canSet(gate(score: 4), long, long + "b"))
        let g = gate(score: 4)
        #expect(!g.canSet(password: long, confirmation: long, isWorking: true, entitled: true))
        #expect(!g.canSet(password: long, confirmation: long, isWorking: false, entitled: false))
    }
}

struct CloudBytesTests {
    @Test func hexShowsSixBytesPerRow() {
        #expect(LinkCloudSeesView.hex(Data([0x00, 0x0f, 0xff, 1, 2, 3, 4])) == "00 0f ff 01 02 03\n04")
        #expect(LinkCloudSeesView.hex(Data()).isEmpty)
    }

    /// The page is built without a vault; its bytes are fixed and start like a real file.
    @Test @MainActor func comparisonNeedsNoVault() {
        _ = LinkCloudSeesView()
        let bytes = LinkCloudSeesView.sampleBytes
        #expect(bytes.count == 72)
        #expect(bytes.prefix(8) == Data("ZENO".utf8) + Data([0, 1, 1, 0]))
        #expect(LinkCloudSeesView.hex(bytes).split(separator: "\n").count == 12)
    }
}
