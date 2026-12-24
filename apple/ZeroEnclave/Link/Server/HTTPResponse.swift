import Foundation

#if ZE_LINK

/// Reads one HTTP/1.1 response piece by piece. The other end may be anything (a router, a proxy),
/// so every length is checked and nothing is trusted.
struct HTTPResponse {
    enum Progress: Equatable { case more, complete, invalid }

    private(set) var status = 0
    private(set) var body = Data()
    /// The connection can carry another request.
    private(set) var keepsAlive = true

    private enum Phase { case head, length(Int), untilClose, chunkSize, chunk(Int), chunkEnd, trailer, complete }
    private static let maxHead = 32 * 1024

    private var phase = Phase.head
    private var buffer = Data()
    private let maxBody: Int

    init(maxBody: Int) { self.maxBody = maxBody }

    /// Nothing of the answer has arrived yet.
    var isUntouched: Bool { status == 0 && buffer.isEmpty }

    mutating func append(_ data: Data) -> Progress {
        buffer.append(data)
        while true {
            switch phase {
            case .head:
                guard let end = buffer.range(of: Data("\r\n\r\n".utf8)) else {
                    return buffer.count > Self.maxHead ? .invalid : .more
                }
                let head = buffer[buffer.startIndex..<end.lowerBound]
                buffer = Data(buffer[end.upperBound...])
                guard readHead(head) else { return .invalid }
            case .length(let left):
                let take = min(left, buffer.count)
                body.append(buffer.prefix(take))
                buffer = Data(buffer.dropFirst(take))
                guard take == left else {
                    phase = .length(left - take)
                    return .more
                }
                phase = .complete
            case .untilClose:
                guard body.count + buffer.count <= maxBody else { return .invalid }
                body.append(buffer)
                buffer = Data()
                return .more
            case .chunkSize:
                guard let line = takeLine() else { return buffer.count > 1024 ? .invalid : .more }
                let digits = line.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces)
                guard !digits.isEmpty, digits.count <= 8, digits.allSatisfy(\.isHexDigit),
                    let size = Int(digits, radix: 16), body.count + size <= maxBody
                else { return .invalid }
                phase = size == 0 ? .trailer : .chunk(size)
            case .chunk(let left):
                let take = min(left, buffer.count)
                body.append(buffer.prefix(take))
                buffer = Data(buffer.dropFirst(take))
                guard take == left else {
                    phase = .chunk(left - take)
                    return .more
                }
                phase = .chunkEnd
            case .chunkEnd:
                guard let line = takeLine() else { return buffer.count > 2 ? .invalid : .more }
                guard line.isEmpty else { return .invalid }
                phase = .chunkSize
            case .trailer:
                guard let line = takeLine() else { return buffer.count > Self.maxHead ? .invalid : .more }
                if line.isEmpty { phase = .complete }
            case .complete:
                // more than one answer to one request: do not use this connection again
                if !buffer.isEmpty { keepsAlive = false }
                return .complete
            }
        }
    }

    /// The other end has closed. True if the answer was complete by then.
    mutating func finish() -> Bool {
        keepsAlive = false
        switch phase {
        case .complete, .untilClose: return true
        default: return false
        }
    }

    private mutating func takeLine() -> String? {
        guard let end = buffer.range(of: Data("\r\n".utf8)) else { return nil }
        let line = String(decoding: buffer[buffer.startIndex..<end.lowerBound], as: UTF8.self)
        buffer = Data(buffer[end.upperBound...])
        return line
    }

    private mutating func readHead(_ head: Data) -> Bool {
        let lines = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n")
        let first = lines[0].split(separator: " ", maxSplits: 2)
        guard first.count >= 2, first[0] == "HTTP/1.1" || first[0] == "HTTP/1.0",
            first[1].count == 3, let code = Int(first[1]), (100..<600).contains(code)
        else { return false }
        // 100 Continue and the like announce the real answer
        if code < 200 { return code != 101 }

        var length: Int?
        var chunked = false
        keepsAlive = first[0] == "HTTP/1.1"
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return false }
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
            switch line[..<colon].lowercased() {
            case "content-length":
                guard !value.isEmpty, value.allSatisfy({ ("0"..."9").contains($0) }), let n = Int(value),
                    length == nil || length == n
                else { return false }
                length = n
            case "transfer-encoding":
                guard value == "chunked" else { return false }
                chunked = true
            case "connection":
                if value.contains("close") { keepsAlive = false }
            default: break
            }
        }
        // both at once is how requests get smuggled
        guard !(chunked && length != nil), (length ?? 0) <= maxBody else { return false }
        status = code
        if chunked {
            phase = .chunkSize
        } else if code == 204 || code == 304 {
            phase = .complete
        } else if let length {
            phase = .length(length)
        } else {
            keepsAlive = false
            phase = .untilClose
        }
        return true
    }
}

#endif
