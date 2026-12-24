import Foundation
import ZeroEnclaveCore

/// Gate for new master passwords: minimum length and estimated strength.
struct PasswordPolicy {
    static let minLength = 12
    static let minScore = 3

    /// Dev app only: any non-empty password, so test vaults are quick to set up.
    /// Not compiled into store builds.
    #if ZE_DEV
        static let relaxedByDefault = true
    #else
        static let relaxedByDefault = false
    #endif

    struct Evaluation: Equatable {
        let length: Int
        let score: Int
        var relaxed = false

        var meetsLength: Bool { relaxed ? length > 0 : length >= PasswordPolicy.minLength }
        var meetsScore: Bool { relaxed || score >= PasswordPolicy.minScore }
        var isAcceptable: Bool { meetsLength && meetsScore }
    }

    let scorer: (String) -> UInt8
    let relaxed: Bool

    init(
        scorer: @escaping (String) -> UInt8 = { passwordStrength(pw: $0) },
        relaxed: Bool = PasswordPolicy.relaxedByDefault
    ) {
        self.scorer = scorer
        self.relaxed = relaxed
    }

    func evaluate(_ password: String) -> Evaluation {
        Evaluation(length: password.count, score: Int(min(scorer(password), 4)), relaxed: relaxed)
    }

    /// Both fields must match and the password must pass the gate.
    func canContinue(password: String, confirmation: String) -> Bool {
        password == confirmation && evaluate(password).isAcceptable
    }
}

/// What a typed password still needs, worded as progress. The thresholds are always the real ones,
/// also in the dev app, where the relaxed policy accepts the password anyway.
enum PasswordHint: Equatable {
    case moreCharacters(Int)
    case anotherWord

    /// Nil for an empty field and for a password that is good enough.
    init?(_ evaluation: PasswordPolicy.Evaluation) {
        if evaluation.length == 0 { return nil }
        if evaluation.length < PasswordPolicy.minLength {
            self = .moreCharacters(PasswordPolicy.minLength - evaluation.length)
        } else if evaluation.score < PasswordPolicy.minScore {
            self = .anotherWord
        } else {
            return nil
        }
    }
}

/// State of the checklist shown while creating a password; mirrors `PasswordPolicy.canContinue`.
struct PasswordRequirements: Equatable {
    let hasMinLength: Bool
    let isStrongEnough: Bool
    let matches: Bool

    init(password: String, confirmation: String, policy: PasswordPolicy = PasswordPolicy()) {
        let evaluation = policy.evaluate(password)
        hasMinLength = evaluation.meetsLength
        isStrongEnough = evaluation.meetsScore
        matches = !confirmation.isEmpty && confirmation == password
    }

    var allMet: Bool { hasMinLength && isStrongEnough && matches }
}
