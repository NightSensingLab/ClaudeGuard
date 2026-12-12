import Foundation
import Darwin

public enum UnixSocketError: Error, LocalizedError, Sendable {
    case invalidPath
    case socketCreateFailed(Int32)
    case connectFailed(Int32)
    case writeFailed
    case invalidHTTPResponse
    case timeout

    public var errorDescription: String? {
        switch self {
        case .invalidPath: return "无效的 Unix Socket 路径"
        case .socketCreateFailed(let e): return "创建 Socket 失败 (errno=\(e))"
        case .connectFailed(let e): return "连接 Socket 失败 (errno=\(e))"
        case .writeFailed: return "发送 HTTP 请求失败"
        case .invalidHTTPResponse: return "无效的 HTTP 响应"
        case .timeout: return "Unix Socket 请求超时"
        }
    }
}

public struct UnixSocketHTTPResponse: Sendable {
    public let statusCode: Int
    public let headers: [String: String]
    public let body: Data
}

public enum UnixSocketHTTPClient {
    public static func request(
        socketPath: String,
        method: String = "GET",
        path: String,
        secret: String? = nil,
        timeoutSeconds: Double = 2.0
    ) async throws -> UnixSocketHTTPResponse {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let response = try requestSync(
                        socketPath: socketPath,
                        method: method,
                        path: path,
                        secret: secret,
                        timeoutSeconds: timeoutSeconds
                    )
                    continuation.resume(returning: response)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    public static func requestSync(
        socketPath: String,
        method: String = "GET",
        path: String,
        secret: String? = nil,
        timeoutSeconds: Double = 2.0
    ) throws -> UnixSocketHTTPResponse {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw UnixSocketError.socketCreateFailed(errno)
        }
        defer { Darwin.close(fd) }

        var tv = timeval()
        let secs = Int(timeoutSeconds)
        let usecs = Int32((timeoutSeconds - Double(secs)) * 1_000_000)
        tv.tv_sec = secs
        tv.tv_usec = usecs
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            throw UnixSocketError.invalidPath
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dest in
                for i in 0..<pathBytes.count {
                    dest[i] = pathBytes[i]
                }
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, addrLen)
            }
        }
        guard connResult == 0 else {
            throw UnixSocketError.connectFailed(errno)
        }

        var req = "\(method) \(path) HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n"
        if let secret, !secret.isEmpty {
            req += "Authorization: Bearer \(secret)\r\n"
        }
        req += "\r\n"

        guard let reqData = req.data(using: .utf8) else {
            throw UnixSocketError.writeFailed
        }

        let sent = reqData.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            var totalSent = 0
            while totalSent < reqData.count {
                let n = Darwin.write(fd, base.advanced(by: totalSent), reqData.count - totalSent)
                if n <= 0 { return -1 }
                totalSent += n
            }
            return totalSent
        }
        guard sent == reqData.count else {
            throw UnixSocketError.writeFailed
        }

        var responseData = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n > 0 {
                responseData.append(buffer, count: n)
            } else if n == 0 {
                break
            } else {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    if !responseData.isEmpty { break }
                    throw UnixSocketError.timeout
                }
                break
            }
        }

        return try parseHTTPResponse(responseData)
    }

    public static func parseHTTPResponse(_ raw: Data) throws -> UnixSocketHTTPResponse {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A]) // \r\n\r\n
        guard let range = raw.range(of: separator) else {
            throw UnixSocketError.invalidHTTPResponse
        }
        let headerData = raw.subdata(in: 0..<range.lowerBound)
        let rawBody = raw.subdata(in: range.upperBound..<raw.count)

        guard let headerString = String(data: headerData, encoding: .utf8) else {
            throw UnixSocketError.invalidHTTPResponse
        }
        let lines = headerString.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw UnixSocketError.invalidHTTPResponse
        }
        let statusParts = statusLine.split(separator: " ")
        guard statusParts.count >= 2, let statusCode = Int(statusParts[1]) else {
            throw UnixSocketError.invalidHTTPResponse
        }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[key] = value
            }
        }

        let body: Data
        if let te = headers["transfer-encoding"]?.lowercased(), te.contains("chunked") {
            body = decodeChunkedBody(rawBody)
        } else {
            body = rawBody
        }

        return UnixSocketHTTPResponse(statusCode: statusCode, headers: headers, body: body)
    }

    public static func decodeChunkedBody(_ data: Data) -> Data {
        var result = Data()
        var index = data.startIndex
        let crlf = Data([0x0D, 0x0A])

        while index < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: index..<data.endIndex) else { break }
            let sizeData = data.subdata(in: index..<lineEnd.lowerBound)
            guard let sizeLine = String(data: sizeData, encoding: .ascii)?
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespaces),
                  let chunkSize = Int(sizeLine, radix: 16) else {
                break
            }
            if chunkSize == 0 { break }
            let chunkStart = lineEnd.upperBound
            let chunkEnd = chunkStart + chunkSize
            guard chunkEnd <= data.endIndex else {
                result.append(data[chunkStart..<data.endIndex])
                break
            }
            result.append(data[chunkStart..<chunkEnd])
            index = chunkEnd + 2 // skip trailing \r\n
        }
        return result
    }
}
