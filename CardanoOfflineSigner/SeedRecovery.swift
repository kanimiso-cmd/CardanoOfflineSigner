import CommonCrypto
import CryptoKit
import Foundation

enum SeedRecovery {
    enum Format: String, CaseIterable, Identifiable {
        case cardano15 = "Cardano標準・15語"
        case cardano24 = "Cardano標準・24語"
        case trezor12 = "Trezor・12語"
        case trezor24 = "Trezor・24語"
        case ledger24 = "Ledger・24語"

        var id: Self { self }

        var wordCount: Int {
            switch self {
            case .cardano15: 15
            case .trezor12: 12
            case .cardano24, .trezor24, .ledger24: 24
            }
        }
    }

    enum Failure: Error {
        case wordCount
        case unknownWord(position: Int)
        case checksum
        case derivation
    }

    private static let vocabulary = BIP39English.words
    private static let indices = Dictionary(
        uniqueKeysWithValues: vocabulary.enumerated().map { ($0.element, $0.offset) }
    )

    nonisolated static func normalizedWord(_ input: String) -> String {
        input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    static func isWord(_ input: String) -> Bool {
        indices[normalizedWord(input)] != nil
    }

    static func suggestions(for input: String) -> [String] {
        let prefix = normalizedWord(input)
        if indices[prefix] != nil { return [prefix] }
        guard prefix.utf8.count >= 3, prefix.utf8.allSatisfy({ (97...122).contains($0) }) else { return [] }
        return Array(vocabulary.lazy.filter { $0.hasPrefix(prefix) }.prefix(8))
    }

    static func restore(words: [String], format: Format, passphrase: String) throws -> Data {
        var entropy: [UInt8]
        let checksum: UInt8
        (entropy, checksum) = try validatedEntropy(words: words, format: format)
        defer { entropy.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }

        switch format {
        case .cardano15, .cardano24, .trezor12:
            return try icarus(entropy: entropy, passphrase: passphrase)
        case .trezor24:
            // CIP-3 Icarus-Trezor retains the full checksum byte for 24 words.
            entropy.append(checksum)
            return try icarus(entropy: entropy, passphrase: passphrase)
        case .ledger24:
            return try ledger(phrase: words.map(normalizedWord).joined(separator: " "), passphrase: passphrase)
        }
    }

    static func validate(words: [String], format: Format) throws {
        var entropy = try validatedEntropy(words: words, format: format).0
        entropy.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
    }

    private static func validatedEntropy(words: [String], format: Format) throws -> ([UInt8], UInt8) {
        guard words.count == format.wordCount else { throw Failure.wordCount }
        let words = words.map(normalizedWord)
        let bitCount = words.count * 11
        let entropyBitCount = bitCount * 32 / 33
        let checksumBitCount = bitCount - entropyBitCount
        var entropy = [UInt8](repeating: 0, count: entropyBitCount / 8)
        var checksum: UInt8 = 0

        for (wordIndex, word) in words.enumerated() {
            guard let index = indices[word] else { throw Failure.unknownWord(position: wordIndex + 1) }
            for bit in 0..<11 {
                let offset = wordIndex * 11 + bit
                let value = UInt8((index >> (10 - bit)) & 1)
                if offset < entropyBitCount {
                    entropy[offset / 8] |= value << (7 - offset % 8)
                } else {
                    checksum = (checksum << 1) | value
                }
            }
        }
        let digestByte = SHA256.hash(data: Data(entropy)).withUnsafeBytes { $0[0] }
        guard checksum == digestByte >> (8 - checksumBitCount) else { throw Failure.checksum }

        return (entropy, checksum)
    }

    static func icarus(entropy: [UInt8], passphrase: String) throws -> Data {
        var root = try pbkdf2(password: passphrase, salt: entropy, rounds: 4096, length: 96)
        root[0] &= 0b1111_1000
        root[31] = (root[31] & 0b0001_1111) | 0b0100_0000
        return root
    }

    private static func ledger(phrase: String, passphrase: String) throws -> Data {
        let seed = try pbkdf2(
            password: phrase.decomposedStringWithCompatibilityMapping,
            salt: Array(("mnemonic" + passphrase.decomposedStringWithCompatibilityMapping).utf8),
            rounds: 2048, length: 64
        )
        let hmacKey = SymmetricKey(data: Data("ed25519 seed".utf8))
        var chainCodeInput = Data([1])
        chainCodeInput.append(seed)
        let chainCode = HMAC<SHA256>.authenticationCode(for: chainCodeInput, using: hmacKey)

        var message = seed
        for _ in 0..<1024 {
            message = Data(HMAC<SHA512>.authenticationCode(for: message, using: hmacKey))
            if message[31] & 0x20 == 0 {
                message[0] &= 0b1111_1000
                message[31] = (message[31] & 0b0111_1111) | 0b0100_0000
                message.append(contentsOf: chainCode)
                return message
            }
        }
        throw Failure.derivation
    }

    private static func pbkdf2(password: String, salt: [UInt8], rounds: UInt32, length: Int) throws -> Data {
        var result = Data(count: length)
        let passwordLength = password.utf8.count
        let status = result.withUnsafeMutableBytes { output in
            password.withCString { bytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2), bytes, passwordLength, salt, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512), rounds,
                    output.bindMemory(to: UInt8.self).baseAddress, output.count
                )
            }
        }
        guard status == kCCSuccess else { throw Failure.derivation }
        return result
    }
}
