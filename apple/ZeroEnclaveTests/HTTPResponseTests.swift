import Foundation
import Testing

@testable import ZeroEnclave

/// Whatever answers at the address of the server: a correct answer is read in pieces of any
/// size, everything else is refused without crashing or filling the memory.
struct HTTPResponseTests {
    private func read(_ text: String, piece: Int = .max, closes: Bool = false) -> (HTTPResponse, HTTPResponse.Progress) {
        var response = HTTPResponse(maxBody: 1000)
        var rest = Data(text.utf8)[...]
        var progress = HTTPResponse.Progress.more
        while !rest.isEmpty, progress == .more {
            progress = response.append(Data(rest.prefix(piece)))
            rest = rest.dropFirst(piece)
        }
        if closes, progress == .more { progress = response.finish() ? .complete : .invalid }
        return (response, progress)
    }

    @Test(arguments: [1, 2, 3, 7, 1000])
    func answersInPieces(piece: Int) {
        let plain = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: b\r\n\r\nhello"
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nhel\r\n2\r\nlo\r\n0\r\nT: r\r\n\r\n"
        let continued = "HTTP/1.1 100 Continue\r\n\r\n" + plain
        for text in [plain, chunked, continued] {
            let (response, progress) = read(text, piece: piece)
            #expect(progress == .complete)
            #expect(response.status == 200)
            #expect(response.body == Data("hello".utf8))
            #expect(response.keepsAlive)
        }
    }

    @Test func closing() {
        let (open, complete) = read("HTTP/1.1 200 OK\r\n\r\nhello", closes: true)
        #expect(complete == .complete)
        #expect(open.body == Data("hello".utf8) && !open.keepsAlive)
        #expect(read("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello", closes: true).1 == .invalid)
        #expect(read("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").0.keepsAlive == false)
        #expect(read("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").0.status == 403)
        #expect(HTTPResponse(maxBody: 1).isUntouched)
    }

    @Test(arguments: [
        "SSH-2.0-OpenSSH\r\n\r\n", "HTTP/2 200\r\n\r\n", "HTTP/1.1 abc\r\n\r\n", "HTTP/1.1 101 Switch\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1001\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFF\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n", "HTTP/1.1 200 OK\r\nnonsense\r\n\r\n",
    ])
    func refused(text: String) {
        #expect(read(text).1 == .invalid)
    }

    @Test func endlessAnswersEnd() {
        #expect(read(String(repeating: "a", count: 40_000)).1 == .invalid)
        #expect(read("HTTP/1.1 200 OK\r\n\r\n" + String(repeating: "a", count: 1001)).1 == .invalid)
    }
}
