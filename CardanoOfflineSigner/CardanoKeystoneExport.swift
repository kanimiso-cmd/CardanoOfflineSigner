import CryptoKit
import Foundation
import URKit

enum CardanoKeystoneExport {
    enum Failure: Error {
        case missingPrimaryAccount
    }

    static func makeUR(vault: PrivateKeyVault, id: UUID, request: KeystoneConnectionRequest? = nil) throws -> UR {
        var root = try vault.loadRoot(id: id)
        defer { root.resetBytes(in: root.startIndex..<root.endIndex) }

        let accounts: [CardanoAccountXPubProvider.AccountXPub]
        if let request {
            accounts = try CardanoAccountXPubProvider.derive(root: root, paths: request.paths)
        } else {
            accounts = try CardanoAccountXPubProvider.deriveAll(root: root)
        }
        let primary: CardanoAccountXPubProvider.AccountXPub
        if let included = accounts.first(where: { $0.purpose == 1852 && $0.accountIndex == 0 }) {
            primary = included
        } else {
            guard let derived = try CardanoAccountXPubProvider.derive(
                root: root, paths: [.init(purpose: 1852, accountIndex: 0)]
            ).first else { throw Failure.missingPrimaryAccount }
            primary = derived
        }

        let fingerprint = fingerprint(for: primary)
        if let expected = request?.fingerprint, expected != fingerprint {
            throw KeystoneConnectionRequest.Failure.wrongKey
        }
        return try RealMultiAccountsURFactory.makeUR(
            cborData: RealMultiAccountsFactory.makeCBOR(
                accounts: accounts,
                fingerprint: fingerprint,
                deviceName: "CardanoOfflineSigner",
                deviceVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
            )
        )
    }

    private static func fingerprint(for account: CardanoAccountXPubProvider.AccountXPub) -> UInt32 {
        // The UR carries a stable signer identifier. The vault only has the
        // Cardano root, so this is separate from a Keystone device's BIP32 fingerprint.
        var material = Data("CardanoOfflineSigner:XFP:v1:".utf8)
        material.append(contentsOf: account.bytes)
        let prefix = SHA256.hash(data: material).prefix(4)
        let fingerprint = prefix.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return fingerprint == 0 ? 1 : fingerprint
    }
}
