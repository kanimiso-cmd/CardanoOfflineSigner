//
//  CardanoMigrationFingerprintTest.swift
//  CardanoOfflineSigner
//
//
import Foundation
import CryptoKit

enum CardanoMigrationFingerprint {

    // 確認コードはSHA-256の先頭80ビット。
    static let displayBytes = 10
    static let codeLength = 16
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ".utf8)
    private static let allowed = Set(alphabet)

    static func calculate(
        request: CardanoMigrationRequestCBOR
    ) -> Data {
        // 用途を明確にするドメイン分離文字列。
        var input = Data(
            "CardanoOfflineSigner-Key-Confirmation-v1".utf8
        )

        // Version, Suite, Session ID, Public Keyを含む。
        input.append(request.encode())

        let digest = SHA256.hash(data: input)

        return Data(digest.prefix(displayBytes))
    }

    static func encode(_ bytes: Data) -> String {
        var buffer: UInt16 = 0
        var bits = 0
        var symbols: [UInt8] = []
        for byte in bytes {
            buffer = (buffer << 8) | UInt16(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                symbols.append(alphabet[Int((buffer >> bits) & 31)])
            }
        }
        if bits > 0 { symbols.append(alphabet[Int((buffer << (5 - bits)) & 31)]) }
        return String(decoding: symbols, as: UTF8.self)
    }

    static func display(request: CardanoMigrationRequestCBOR) -> String {
        let symbols = Array(encode(calculate(request: request)).utf8)
        return stride(from: 0, to: symbols.count, by: 4)
            .map { String(decoding: symbols[$0..<($0 + 4)], as: UTF8.self) }
            .joined(separator: "-")
    }

    static func normalize(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.allSatisfy({ $0 < 128 }) else { return nil }
        let bytes = trimmed.uppercased().utf8.filter { $0 != 45 }
        guard bytes.count == codeLength, bytes.allSatisfy({ allowed.contains($0) }) else { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }
}
