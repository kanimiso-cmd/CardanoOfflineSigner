import CryptoKit
import Foundation
import URKit

@available(iOS 26.0, *)
enum VaultMigrationTransfer {
    static let requestType = "cardano-vault-migration-request-v2"
    static let transferType = "cardano-vault-migration-transfer-v2"
    static let receiptType = "cardano-vault-migration-receipt-v2"

    private static let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    private static let info = Data("CardanoOfflineSigner/VaultMigration/v2".utf8)
    private static let receiptContext = Data("CardanoOfflineSigner/VaultMigration/receipt/v2".utf8)
    private static let rootSize = 96
    private static let encapsulationSize = 1120

    static let maximumKeys = 32
    private static let maximumPlaintext = 12 * 1024

    enum Failure: Error {
        case invalidQR, invalidRoot, invalidReceipt, wrongRequest, storageMismatch, invalidSelection, batchTooLarge
        case rollbackFailed
    }

    private struct Item: Codable {
        let name: String
        var root: Data
    }

    private static func erase(_ items: inout [Item]) {
        for index in items.indices { items[index].root.resetBytes(in: 0..<items[index].root.count) }
    }

    struct Receiver {
        private let key: XWingMLKEM768X25519.PrivateKey
        let request: CardanoMigrationRequestCBOR

        init() throws {
            key = try XWingMLKEM768X25519.PrivateKey.generate()
            request = try CardanoMigrationRequestCBOR(session: .generate(),
                recipientPublicKey: key.publicKey.hpkeRepresentation(kem: suite.kem))
        }

        func requestQR() throws -> UR {
            try UR(type: requestType, cbor: .bytes(request.encode()))
        }

        func receive(_ ur: UR, into vault: PrivateKeyVault) throws -> ([PrivateKeyVault.Entry], UR) {
            let payload = try transferPayload(ur)
            let binding = requestDigest(request)
            guard Data(payload.prefix(32)) == binding else { throw Failure.wrongRequest }
            let encapsulation = Data(payload.dropFirst(32).prefix(encapsulationSize))
            let ciphertext = Data(payload.dropFirst(32 + encapsulationSize))
            var receiver = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: encapsulation)
            var plaintext = try receiver.open(ciphertext, authenticating: binding)
            defer { plaintext.resetBytes(in: 0..<plaintext.count) }
            var items = try JSONDecoder().decode([Item].self, from: plaintext)
            defer { erase(&items) }
            guard (1...maximumKeys).contains(items.count) else { throw Failure.invalidSelection }
            let account = CardanoAccountXPubProvider.Path(purpose: 1852, accountIndex: 0)
            for item in items {
                guard item.root.count == rootSize, !item.name.isEmpty,
                      item.name == item.name.trimmingCharacters(in: .whitespacesAndNewlines) else {
                    throw Failure.invalidRoot
                }
                _ = try CardanoAccountXPubProvider.derive(root: item.root, paths: [account])
            }
            let receiptKey = try receiver.exportSecret(context: receiptContext, outputByteCount: 32)
            var saved: [PrivateKeyVault.Entry] = []
            do {
                for item in items { saved.append(try vault.save(root: item.root, name: item.name)) }
                let names = Dictionary(uniqueKeysWithValues: try vault.list().map { ($0.id, $0.name) })
                for (entry, item) in zip(saved, items) {
                    var stored = try vault.loadRoot(id: entry.id)
                    defer { stored.resetBytes(in: 0..<stored.count) }
                    guard stored == item.root, names[entry.id] == item.name else { throw Failure.storageMismatch }
                }
                let proof = receipt(receiptKey, payload: payload, plaintext: plaintext)
                return (saved, try UR(type: receiptType, cbor: .bytes(binding + proof)))
            } catch {
                var cleanupFailed = false
                for entry in saved.reversed() {
                    do { try vault.delete(id: entry.id) }
                    catch { cleanupFailed = true }
                }
                if cleanupFailed { throw Failure.rollbackFailed }
                throw error
            }
        }
    }

    struct Outgoing {
        let qr: UR
        private let binding: Data
        private let proof: Data

        fileprivate init(qr: UR, binding: Data, proof: Data) {
            self.qr = qr
            self.binding = binding
            self.proof = proof
        }

        func verify(_ ur: UR) throws {
            guard ur.type == receiptType, case let .bytes(bytes) = ur.cbor, bytes.count == 64,
                  Data(bytes.prefix(32)) == binding,
                  Self.equalProof(Data(bytes.suffix(32)), proof) else { throw Failure.invalidReceipt }
        }

        private static func equalProof(_ actual: Data, _ expected: Data) -> Bool {
            // Compare the two fixed-length authentication codes without early exit.
            zip(actual, expected).reduce(UInt8.zero) { $0 | ($1.0 ^ $1.1) } == 0
        }
    }

    static func parseRequest(_ ur: UR) throws -> CardanoMigrationRequestCBOR {
        guard ur.type == requestType, case .bytes(let bytes) = ur.cbor else { throw Failure.invalidQR }
        let request = try CardanoMigrationRequestCBOR.decode(bytes)
        guard request.encode() == bytes else { throw Failure.invalidQR }
        _ = try XWingMLKEM768X25519.PublicKey(request.recipientPublicKey, kem: suite.kem)
        return request
    }

    static func send(vault: PrivateKeyVault, ids: [UUID], request: CardanoMigrationRequestCBOR) throws -> Outgoing {
        guard (1...maximumKeys).contains(ids.count), Set(ids).count == ids.count else {
            throw Failure.invalidSelection
        }
        let names = Dictionary(uniqueKeysWithValues: try vault.list().map { ($0.id, $0.name) })
        var items: [Item] = []
        defer { erase(&items) }
        var nameBytes = 0
        for id in ids {
            guard let name = names[id] else { throw Failure.invalidSelection }
            guard name.utf8.count <= maximumPlaintext - nameBytes else { throw Failure.batchTooLarge }
            nameBytes += name.utf8.count
            items.append(Item(name: name, root: try vault.loadRoot(id: id)))
        }
        var plaintext = try JSONEncoder().encode(items)
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        guard plaintext.count <= maximumPlaintext else { throw Failure.batchTooLarge }
        let publicKey = try XWingMLKEM768X25519.PublicKey(request.recipientPublicKey, kem: suite.kem)
        let binding = requestDigest(request)
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: suite, info: info)
        let sealed = try sender.seal(plaintext, authenticating: binding)
        guard sender.encapsulatedKey.count == encapsulationSize else { throw Failure.invalidQR }
        let payload = binding + sender.encapsulatedKey + sealed
        let receiptKey = try sender.exportSecret(context: receiptContext, outputByteCount: 32)
        let proof = receipt(receiptKey, payload: payload, plaintext: plaintext)
        return try Outgoing(qr: UR(type: transferType, cbor: .bytes(payload)), binding: binding, proof: proof)
    }

    private static func requestDigest(_ request: CardanoMigrationRequestCBOR) -> Data {
        Data(SHA256.hash(data: info + request.encode()))
    }

    private static func transferPayload(_ ur: UR) throws -> Data {
        let overhead = 32 + encapsulationSize + 16
        guard ur.type == transferType, case .bytes(let bytes) = ur.cbor,
              bytes.count > overhead, bytes.count <= overhead + maximumPlaintext else { throw Failure.invalidQR }
        return bytes
    }

    private static func receipt(_ key: SymmetricKey, payload: Data, plaintext: Data) -> Data {
        var mac = HMAC<SHA256>(key: key)
        mac.update(data: receiptContext)
        mac.update(data: Data(SHA256.hash(data: payload)))
        mac.update(data: plaintext)
        return Data(mac.finalize())
    }
}
