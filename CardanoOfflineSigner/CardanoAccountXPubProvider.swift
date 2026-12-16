import CardanoRustBridge
import Foundation

enum CardanoAccountXPubProvider {
    struct Path: Hashable, Sendable {
        let purpose: UInt32
        let accountIndex: UInt32
    }

    struct AccountXPub {
        let purpose: UInt32
        let accountIndex: UInt32
        let publicKey: [UInt8]
        let chainCode: [UInt8]

        var path: String { "m/\(purpose)'/1815'/\(accountIndex)'" }
        var bytes: [UInt8] { publicKey + chainCode }
    }

    enum Failure: Error {
        case invalidRoot
        case derivationFailed(purpose: UInt32, account: UInt32, status: Int32)
    }

    static func deriveAll(root: Data) throws -> [AccountXPub] {
        let paths = [Path(purpose: 1854, accountIndex: 0)]
            + (0...7).map { Path(purpose: 1852, accountIndex: UInt32($0)) }
        return try derive(root: root, paths: paths)
    }

    static func derive(root: Data, paths: [Path]) throws -> [AccountXPub] {
        guard root.count == 96 else { throw Failure.invalidRoot }
        return try root.withUnsafeBytes { rootBuffer in
            let rootBytes = rootBuffer.bindMemory(to: UInt8.self)
            return try paths.map { path in
                let (purpose, accountIndex) = (path.purpose, path.accountIndex)
                var xpub = [UInt8](repeating: 0, count: 64)
                let status = cardano_ffi_derive_xpub(
                    rootBytes.baseAddress, rootBytes.count, purpose, accountIndex, &xpub, 64
                )
                guard status == 1 else {
                    throw Failure.derivationFailed(purpose: purpose, account: accountIndex, status: status)
                }
                return AccountXPub(
                    purpose: purpose,
                    accountIndex: accountIndex,
                    publicKey: Array(xpub.prefix(32)),
                    chainCode: Array(xpub.suffix(32))
                )
            }
        }
    }
}
