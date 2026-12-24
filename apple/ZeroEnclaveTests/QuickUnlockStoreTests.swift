import Foundation
import LocalAuthentication
import Security
import Testing

@testable import ZeroEnclave

private let pinTestService = "com.zeroenclave.app.tests.pin"

#if targetEnvironment(simulator)
    /// The simulator ignores the password of a keychain item; this one does not.
    private final class CheckedSecret: PinLockedSecret, @unchecked Sendable {
        private let lock = NSLock()
        private var stored: (secret: Data, password: String)?

        var exists: Bool { lock.withLock { stored != nil } }
        func store(_ secret: Data, password: String) -> Bool {
            lock.withLock { stored = (secret, password) }
            return true
        }
        func load(password: String) -> (OSStatus, Data?) {
            lock.withLock {
                guard let stored else { return (errSecItemNotFound, nil) }
                return stored.password == password ? (errSecSuccess, stored.secret) : (errSecAuthFailed, nil)
            }
        }
        func delete() { lock.withLock { stored = nil } }
    }

    private let checksOldPin = false
    private func newStore() -> KeychainPinStore { KeychainPinStore(service: pinTestService, item: CheckedSecret()) }
#else
    private let checksOldPin = true
    private func newStore() -> KeychainPinStore { KeychainPinStore(service: pinTestService) }
#endif

/// Stands in for what the core derives from the PIN.
private func pw(_ pin: String) -> String { "derived-" + pin }

private var pinKeychainWorks: Bool {
    let store = KeychainPinStore(service: pinTestService)
    defer { store.deleteKey() }
    return (try? store.createKey(password: pw("000000"))) != nil
}

/// The PIN store against the real keychain. Needs a device passcode; without one iOS refuses the
/// items and there is nothing to test.
@Suite(.serialized, .enabled(if: pinKeychainWorks))
struct KeychainPinStoreTests {
    private let store = newStore()

    @Test func rightPin() throws {
        defer { store.deleteKey() }
        let secret = try store.createKey(password: pw("123456"))
        #expect(secret.count == 32 && store.hasKey && !store.isPaused)
        for _ in 0..<3 { #expect(try store.loadKey(password: pw("123456"), pin: "123456") == secret) }
        #expect(!store.isPaused)
        store.deleteKey()
        #expect(!store.hasKey && !store.isPaused)
    }

    @Test func oneAttemptPerEntry() throws {
        defer { store.deleteKey() }
        let secret = try store.createKey(password: pw("123456"))
        #expect(throws: PinKeyError.wrongPin) { try store.loadKey(password: pw("654321"), pin: "654321") }
        #expect(store.hasKey && store.isPaused)
        // not even the right PIN before the master password
        #expect(throws: PinKeyError.invalidated) { try store.loadKey(password: pw("123456"), pin: "123456") }
        #expect(store.isPaused)
        store.resume()
        #expect(!store.isPaused)
        #expect(try store.loadKey(password: pw("123456"), pin: "123456") == secret)
    }

    /// Many at once: the permit goes to one of them.
    @Test func attemptsAtTheSameTime() async throws {
        defer { store.deleteKey() }
        _ = try store.createKey(password: pw("123456"))
        let store = store
        let tried = await withTaskGroup(of: Bool.self) { group in
            for i in 0..<20 {
                group.addTask {
                    do { _ = try store.loadKey(password: pw(String(format: "%06d", i)), pin: String(format: "%06d", i)) } catch PinKeyError.wrongPin { return true } catch {}
                    return false
                }
            }
            return await group.reduce(0) { $0 + ($1 ? 1 : 0) }
        }
        #expect(tried == 1 && store.isPaused)
    }

    @Test func pauseAndResume() throws {
        defer { store.deleteKey() }
        store.resume()
        #expect(!store.hasKey, "nothing to resume")
        _ = try store.createKey(password: pw("123456"))
        store.pause()
        #expect(store.isPaused)
        store.resume()
        #expect(!store.isPaused)
    }

    /// What 2026.12.3 has stored: a ciphertext to a P-256 key. Moved over by the right PIN.
    @Test(arguments: [false, true]) func movesTheOldKey(wrongFirst: Bool) throws {
        defer { store.deleteKey() }
        let secret = Data((0..<32).map { $0 })
        try #require(OldStore.create(service: pinTestService, secret: secret, pin: "123456"))
        #expect(store.hasKey && !store.isPaused)
        if wrongFirst, checksOldPin {
            #expect(throws: PinKeyError.wrongPin) { try store.loadKey(password: pw("654321"), pin: "654321") }
            #expect(store.isPaused)
            #expect(throws: PinKeyError.invalidated) { try store.loadKey(password: pw("123456"), pin: "123456") }
            store.resume()
            #expect(!store.isPaused)
        }
        #expect(try store.loadKey(password: pw("123456"), pin: "123456") == secret)
        #expect(!OldStore.exists(service: pinTestService), "key and ciphertext are gone")
        #expect(try store.loadKey(password: pw("123456"), pin: "123456") == secret)
        #expect(throws: PinKeyError.wrongPin) { try store.loadKey(password: pw("654321"), pin: "654321") }
    }
}

/// How the app stored the PIN secret until 2026.12.3.
private enum OldStore {
    static func keyQuery(_ service: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey, kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: Data(service.utf8),
        ]
    }

    static func create(service: String, secret: Data, pin: String) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        context.setCredential(Data(pin.utf8), type: .applicationPassword)
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .applicationPassword], nil)!
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseAuthenticationContext as String: context,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true, kSecAttrApplicationTag as String: Data(service.utf8),
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
            let sealed = SecKeyCreateEncryptedData(
                SecKeyCopyPublicKey(key)!, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM, secret as CFData, nil)
        else { return false }
        var item = LockedKeychainItem.query(service: service, account: "se-secret")
        item[kSecValueData as String] = sealed as Data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    static func exists(service: String) -> Bool {
        let items = ["se-secret", "se-secret-paused"].map { LockedKeychainItem.query(service: service, account: $0) }
        return (items + [keyQuery(service)]).contains { SecItemCopyMatching($0 as CFDictionary, nil) == errSecSuccess }
    }
}

/// How long the keychain takes to refuse a wrong password on this device. Every PIN guess of
/// someone with code on the unlocked device costs exactly this (threat model §4.9). Only on a
/// device: the simulator does not check the password at all.
@Suite(.serialized, .enabled(if: pinKeychainChecksPasswords))
struct PinGuessCostTests {
    @Test func wrongPasswordTiming() throws {
        let item = PinLockedItem(service: pinTestService + ".timing")
        defer { item.delete() }
        try #require(item.store(Data(repeating: 7, count: 32), password: "right password"))
        let rounds = 200
        let clock = ContinuousClock()
        var refused = 0
        let wrong = clock.measure {
            for i in 0..<rounds where item.load(password: "wrong \(i)").1 == nil { refused += 1 }
        }
        let right = clock.measure { _ = item.load(password: "right password") }
        #expect(refused == rounds)
        let each = wrong / rounds
        let all = each * 1_000_000
        print(
            "PIN-GUESS-COST: \(each) per wrong password (\(rounds) rounds), right one \(right),",
            "all 10^6 six-digit PINs: \(all.components.seconds / 3600) h,",
            "all 10^8 eight-digit PINs: \(all.components.seconds * 100 / 86_400) days")
    }
}

#if targetEnvironment(simulator)
    private let pinKeychainChecksPasswords = false
#else
    private let pinKeychainChecksPasswords = true
#endif
