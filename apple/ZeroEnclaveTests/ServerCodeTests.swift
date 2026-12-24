import Testing

@testable import ZeroEnclave

struct ServerCodeTests {
    @Test func aCodeIsShownInBlocks() {
        let full = "ABCDE-FGHJK-MNPQR-STVWX"
        #expect(ServerTypedEntry.blocks("abcdefghjkmnpqrstvwx") == full)
        #expect(ServerTypedEntry.blocks(" abcde fghjk\nmnpqr-stvwx ") == full)
        #expect(ServerTypedEntry.blocks(full) == full)
        #expect(ServerTypedEntry.blocks(full + "YZ") == full)
        #expect(ServerTypedEntry.blocks("ABCDEF") == "ABCDE-F")
        // deleting back over a separator does not bring it back
        #expect(ServerTypedEntry.blocks("ABCDE-") == "ABCDE")
        #expect(ServerTypedEntry.blocks("") == "")
    }
}
