import AuthenticationServices
import Security
import UIKit

/// Offers a secret to the password manager the user chose in iOS. iOS asks before it saves
/// anything. Needs the associated domain, see `ZE_PASSWORD_SAVING` in Base.xcconfig.
@MainActor
enum PasswordSaving {
    enum Outcome { case saved, cancelled, failed }

    nonisolated static let domain = "zeroenclave.com"

    /// False while iOS would refuse to save; nothing in the app may promise it then.
    #if ZE_PASSWORD_SAVING
        nonisolated static let isAvailable = true
    #else
        nonisolated static let isAvailable = false
    #endif

    /// One request at a time, so two system prompts never compete.
    private static var last: Task<Outcome, Never>?

    @discardableResult
    static func save(masterPassword: String) async -> Outcome {
        await save(masterPassword, account: String(localized: "Master password"), title: "Zero Enclave")
    }

    /// Returns once iOS has its answer, so the question never covers the recovery key. Goes on
    /// after `limit` in case iOS never asks.
    static func saveFirst(masterPassword: String, limit: Duration = .seconds(20)) async {
        let answered = Flag()
        Task {
            await save(masterPassword: masterPassword)
            answered.isSet = true
        }
        let end = ContinuousClock.now + limit
        while !answered.isSet, ContinuousClock.now < end { try? await Task.sleep(for: .milliseconds(50)) }
    }

    private final class Flag { var isSet = false }

    static func save(recoveryKey: String) async -> Outcome {
        let name = String(localized: "Recovery key")
        // iOS shows the title in its question; it must not look like the one for the password.
        return await save(recoveryKey, account: name, title: "Zero Enclave: \(name)")
    }

    private static func save(_ secret: String, account: String, title: String) async -> Outcome {
        guard isAvailable else { return .failed }
        let previous = last
        let request = Task {
            _ = await previous?.value
            return await ask(secret, account: account, title: title)
        }
        last = request
        return await request.value
    }

    private static func ask(_ secret: String, account: String, title: String) async -> Outcome {
        if #available(iOS 26.2, *) {
            let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
            guard let anchor = scene?.keyWindow else { return .failed }
            do {
                try await ASCredentialDataManager().save(
                    password: ASPasswordCredential(user: account, password: secret),
                    for: ASAutoFillURLScope(host: domain), title: title, anchor: anchor)
                return .saved
            } catch let error as ASAuthorizationError where error.code == .canceled {
                return .cancelled
            } catch {
                return .failed
            }
        }
        return await withCheckedContinuation { continuation in
            SecAddSharedWebCredential(domain as CFString, account as CFString, secret as CFString) { error in
                guard let error else { return continuation.resume(returning: .saved) }
                let cancelled = CFErrorGetCode(error) == Int(errSecUserCanceled)
                continuation.resume(returning: cancelled ? .cancelled : .failed)
            }
        }
    }
}
