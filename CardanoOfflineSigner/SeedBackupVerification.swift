import Foundation

enum SeedBackupVerification {
    static func matches(
        words: [String], format: SeedRecovery.Format, passphrase: String,
        vault: PrivateKeyVault, id: UUID
    ) throws -> Bool {
        var restored = try SeedRecovery.restore(words: words, format: format, passphrase: passphrase)
        defer { restored.resetBytes(in: restored.startIndex..<restored.endIndex) }
        var stored = try vault.loadRoot(id: id)
        defer { stored.resetBytes(in: stored.startIndex..<stored.endIndex) }
        guard stored.count == restored.count else { return false }
        return zip(stored, restored).reduce(UInt8.zero) { $0 | ($1.0 ^ $1.1) } == 0
    }
}
