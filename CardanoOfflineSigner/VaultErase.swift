import Foundation

struct VaultErase {
    let password: AppPassword
    let eraseKeys: () throws -> Void
    let eraseRecords: () throws -> Void

    static func live() -> VaultErase {
        VaultErase(
            password: AppPassword(store: KeychainAppPasswordStore(), eraseOnLimit: true),
            eraseKeys: { try PrivateKeyVault.liveKeyStore.deleteAll() },
            eraseRecords: {
                UserDefaults.standard.removeObject(forKey: SigningMode.preference)
                try PrivateKeyVault.live().deleteAllRecords()
                try AddressMemoStore.live().erase()
            }
        )
    }

    func resumeIfPending() throws -> Bool {
        guard try password.state() == .erasePending else { return false }

        // Keep the pending record until both idempotent vault operations succeed.
        try eraseKeys()
        try eraseRecords()
        try password.store.delete()
        return true
    }
}
