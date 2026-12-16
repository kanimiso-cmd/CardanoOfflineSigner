import CryptoKit
import Foundation
import Security

struct SeedBackup {
    enum Failure: Error {
        case randomness(OSStatus)
        case entropyLength
        case unconfirmed
        case invalidPassphrase
        case passphraseMismatch
    }

    enum Protection {
        case withoutPassphrase
        case withPassphrase(String, confirmation: String)

        var isValid: Bool {
            (try? validatedPassphrase()) != nil
        }

        fileprivate func validatedPassphrase() throws -> String {
            switch self {
            case .withoutPassphrase:
                return ""
            case let .withPassphrase(value, confirmation):
                guard SeedBackup.isSupportedPassphrase(value) else { throw Failure.invalidPassphrase }
                guard value.utf8.elementsEqual(confirmation.utf8) else { throw Failure.passphraseMismatch }
                return value
            }
        }
    }

    static let wordCount = 24
    static let maximumPassphraseLength = 128
    private static let entropyLength = 32
    let words: [String]
    private(set) var isConfirmed = false

    init() throws {
        var entropy = Data(count: Self.entropyLength)
        defer { entropy.resetBytes(in: entropy.startIndex..<entropy.endIndex) }
        let status = entropy.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { throw Failure.randomness(status) }
        try self.init(entropy: entropy)
    }

    init(entropy: Data) throws {
        guard entropy.count == Self.entropyLength else { throw Failure.entropyLength }
        var bytes = Array(entropy)
        bytes.append(SHA256.hash(data: entropy).withUnsafeBytes { $0[0] })
        defer { bytes.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }

        words = (0..<Self.wordCount).map { word in
            let start = word * 11
            var index = 0
            for offset in start..<(start + 11) {
                let bit = (bytes[offset / 8] >> (7 - offset % 8)) & 1
                index = (index << 1) | Int(bit)
            }
            return BIP39English.words[index]
        }
    }

    mutating func confirm(_ enteredWords: [String]) -> Bool {
        isConfirmed = enteredWords.count == Self.wordCount
            && enteredWords.map(SeedRecovery.normalizedWord) == words
        return isConfirmed
    }

    mutating func resetConfirmation() {
        isConfirmed = false
    }

    static func isSupportedPassphrase(_ value: String) -> Bool {
        let bytes = value.utf8
        return (1...maximumPassphraseLength).contains(bytes.count)
            && bytes.allSatisfy { (32...126).contains($0) }
    }

    func confirmedRoot(protection: Protection) throws -> Data {
        guard isConfirmed else { throw Failure.unconfirmed }
        let passphrase = try protection.validatedPassphrase()
        return try SeedRecovery.restore(words: words, format: .cardano24, passphrase: passphrase)
    }
}
