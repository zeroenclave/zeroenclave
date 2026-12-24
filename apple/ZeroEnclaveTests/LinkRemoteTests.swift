import Foundation
import Testing
import ZeroEnclaveCore

@testable import ZeroEnclave

/// Input from the iCloud container is untrusted: dates, names and sizes must not crash or
/// exhaust memory.
struct LinkRemoteTests {
    @Test func datesBefore1970AndOutOfRangeDoNotTrap() {
        #expect(ICloudRemote.milliseconds(Date(timeIntervalSince1970: -1)) == 0)
        #expect(ICloudRemote.milliseconds(Date(timeIntervalSince1970: -1e12)) == 0)
        #expect(ICloudRemote.milliseconds(Date(timeIntervalSince1970: 1.5)) == 1500)
        #expect(ICloudRemote.milliseconds(Date(timeIntervalSince1970: .infinity)) == 0)
        #expect(ICloudRemote.milliseconds(Date(timeIntervalSince1970: 1e30)) == UInt64.max)
    }

    @Test func objectIDsAreLowercaseASCIIHex() {
        #expect(ICloudRemote.isObjectID(String(repeating: "a1", count: 16)))
        #expect(!ICloudRemote.isObjectID(String(repeating: "A1", count: 16)))
        #expect(!ICloudRemote.isObjectID(String(repeating: "a", count: 31)))
        // Full-width digits pass `isHexDigit`, not this check.
        #expect(!ICloudRemote.isObjectID(String(repeating: "\u{FF11}", count: 32)))
        #expect(!ICloudRemote.isObjectID("../" + String(repeating: "a", count: 29)))
    }

    @Test func aFullDeviceIsNotAFullICloud() {
        func cocoa(_ code: Int, _ under: NSError? = nil) -> NSError {
            NSError(
                domain: NSCocoaErrorDomain, code: code,
                userInfo: under.map { [NSUnderlyingErrorKey: $0] } ?? [:])
        }
        let noSpace = NSError(domain: NSPOSIXErrorDomain, code: Int(ENOSPC))
        let quota = cocoa(NSUbiquitousFileNotUploadedDueToQuotaError)
        for error in [noSpace, cocoa(NSFileWriteOutOfSpaceError), cocoa(NSFileWriteUnknownError, noSpace)] {
            #expect(ICloudRemote.map(error) == .DeviceFull)
            #expect(!ICloudRemote.isQuotaError(error))
        }
        #expect(ICloudRemote.map(quota) == .QuotaExceeded)
        #expect(ICloudRemote.map(cocoa(NSFileNoSuchFileError)) == .NotFound)
        #expect(ICloudRemote.map(cocoa(NSUbiquitousFileUbiquityServerNotAvailable)) == .Unavailable)
        #expect(ICloudRemote.map(cocoa(NSFileWriteUnknownError)) == .Failed)

        // Only a file that iCloud still lacks counts; an old error on an uploaded one does not.
        #expect(ICloudRemote.isOverQuota(uploaded: false, error: quota))
        #expect(ICloudRemote.isOverQuota(uploaded: nil, error: cocoa(1, quota)))
        #expect(!ICloudRemote.isOverQuota(uploaded: true, error: quota))
        #expect(!ICloudRemote.isOverQuota(uploaded: false, error: nil))
        #expect(!ICloudRemote.isOverQuota(uploaded: false, error: cocoa(NSUbiquitousFileUbiquityServerNotAvailable)))
    }

    @MainActor @Test func aFullDeviceHasItsOwnMessage() {
        #expect(VaultService.message(for: ZeError.DeviceFull) == String(localized: "Device storage is full"))
        #expect(VaultService.message(for: ZeError.RemoteQuota) == String(localized: "iCloud storage is full"))
        let item = LinkAttention.deviceFull
        #expect(item.isImportant && item.buttons.isEmpty && item.symbol == LinkAttention.quotaExceeded.symbol)
        #expect(item.title != LinkAttention.quotaExceeded.title)
        #expect(item.message == LinkAttention.quotaExceeded.message)
    }

    @Test func oversizedSmallFilesAreNotRead() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let small = dir.appending(path: "vault.zev")
        try Data(repeating: 1, count: 1299).write(to: small)
        #expect(try ICloudRemote.readSmall(small)?.count == 1299)
        let huge = dir.appending(path: "ended.zes")
        try Data(repeating: 2, count: 10 * 1024 * 1024).write(to: huge)
        #expect(try ICloudRemote.readSmall(huge) == nil)
    }
}

/// Link notices belong to the vault that was open (threat model §4.13).
@MainActor
struct LinkNoticeTests {
    @Test func anOldEntryOfTheSameDeviceIsNotListed() {
        let day: UInt64 = 24 * 60 * 60 * 1000, now = 100 * day
        func device(_ name: String?, daysAgo: UInt64, this: Bool = false, model: String = "iPhone") -> LinkDeviceInfo {
            LinkDeviceInfo(model: model, name: name, lastActiveMs: now - daysAgo * day, thisDevice: this)
        }
        func listed(_ devices: [LinkDeviceInfo]) -> [LinkDeviceInfo] { LinkService.listed(devices, nowMs: now) }
        let this = device("A", daysAgo: 0, this: true)
        #expect(listed([this, device("A", daysAgo: 4), device("A", daysAgo: 4)]) == [this])
        // In use lately, another name or kind, or no name at all: may be a device of its own.
        for other in [device("A", daysAgo: 1), device("B", daysAgo: 50), device("A", daysAgo: 4, model: "iPad"),
            device(nil, daysAgo: 4)]
        {
            #expect(listed([this, other]) == [this, other])
        }
        // Of another device the latest entry stays, however old.
        #expect(listed([this, device("B", daysAgo: 9), device("B", daysAgo: 9), device("B", daysAgo: 12)])
            == [this, device("B", daysAgo: 9)])
        // This device stays even if its own entry is the oldest.
        let old = device("A", daysAgo: 9, this: true)
        #expect(listed([old, device("A", daysAgo: 1)]) == [old, device("A", daysAgo: 1)])
    }

    @Test func noticesEndWithTheVaultAndIgnoreOtherVaults() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = VaultService(root: root, defaultsDomain: nil)
        let link = LinkService(
            root: root, vault: vault, purchases: LinkPurchases(defaults: UserDefaults(suiteName: UUID().uuidString)!))
        #expect(link.take([.passwordChangedElsewhere], passHandle: nil))
        #expect(link.notices == [.passwordChangedElsewhere])
        link.vaultLocked()
        #expect(link.notices.isEmpty)
    }
}
