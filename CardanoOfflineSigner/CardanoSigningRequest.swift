import CardanoRustBridge
import Foundation
import URKit

struct CardanoSigningRequest {
    enum Failure: Error {
        case malformed, unsupported, inputs, wrongKey, changed, signing

        var message: String {
            switch self {
            case .malformed: appText("署名要求の形式が不正です。", "The signing request is malformed.")
            case .unsupported: appText("この取引には署名未対応の項目が含まれています。", "This transaction includes unsupported fields.")
            case .inputs: appText("取引の入力参照、ネットワーク、または申告金額が一致しません。", "The input references, network, or reported amounts do not match.")
            case .wrongKey: appText("選択した秘密鍵は、この署名要求の鍵と一致しません。", "The selected key does not match this signing request.")
            case .changed: appText("確認した取引と署名対象が一致しません。", "The transaction differs from the one you reviewed.")
            case .signing: appText("取引の署名を生成できませんでした。", "Could not sign the transaction.")
            }
        }

        init(status: Int32) {
            switch status {
            case -1: self = .malformed
            case -2: self = .unsupported
            case -3: self = .inputs
            case -4: self = .wrongKey
            case -5: self = .changed
            default: self = .signing
            }
        }
    }

    struct Input: Identifiable {
        let transactionID: Data
        let outputIndex: UInt32
        let lovelace: UInt64

        var transactionIDHex: String { transactionID.map { String(format: "%02x", $0) }.joined() }
        var id: String { "\(transactionIDHex)#\(outputIndex)" }

        init(_ item: CBOR) throws {
            guard case let .tagged(2201, .map(fields)) = item,
                  case let .bytes(txID)? = fields.get(1), txID.count == 32,
                  case let .unsigned(index)? = fields.get(2), let outputIndex = UInt32(exactly: index),
                  case let .text(amount)? = fields.get(3), let lovelace = UInt64(amount)
            else { throw Failure.malformed }
            transactionID = txID
            self.outputIndex = outputIndex
            self.lovelace = lovelace
        }
    }

    let review: CardanoTransactionReview
    let network: String
    let reportedInput: UInt64
    let inputs: [Input]
    var inputCount: Int { inputs.count }
    let validUntil: UInt64?
    let validFrom: UInt64?
    let outputAddresses: [String]

    private let requestID: Data?
    private let transaction: Data
    private let utxos: Data

    init(ur: UR) throws {
        guard ur.type == "cardano-sign-request", case let .map(fields) = ur.cbor,
              case let .bytes(transaction)? = fields.get(2), transaction.count <= 65_536,
              let inputs = fields.get(3), case let .array(inputItems) = inputs,
              fields.entries.allSatisfy({ item in
                  guard case let .unsigned(key) = item.key else { return false }
                  return (1...5).contains(key)
              }) else { throw Failure.malformed }

        if let id = fields.get(1) {
            guard case let .tagged(37, .bytes(bytes)) = id, bytes.count == 16 else { throw Failure.malformed }
            requestID = bytes
        } else {
            requestID = nil
        }
        if let signers = fields.get(4) {
            guard case let .array(values) = signers, values.isEmpty else { throw Failure.unsupported }
        }
        if let origin = fields.get(5) {
            guard case let .text(value) = origin, value.utf8.count <= 256 else { throw Failure.malformed }
        }

        self.transaction = transaction
        utxos = inputs.cborData
        let report = try Self.call(transaction: transaction, utxos: utxos) { tx, inputs, output in
            cardano_ffi_review_transfer(tx.baseAddress, tx.count, inputs.baseAddress, inputs.count,
                                        output.baseAddress, output.count)
        }
        guard case let .array(items) = try CBOR(report), items.count == 7,
              case let .bytes(hash) = items[0],
              case let .unsigned(networkID) = items[1],
              case let .unsigned(reportedInput) = items[2],
              case let .unsigned(inputCount) = items[3],
              case let .array(addressValues) = items[6],
              let review = CardanoTransactionReview.parse(transaction),
              hash == review.transactionHash else { throw Failure.malformed }

        outputAddresses = try addressValues.map { value in
            guard case let .text(address) = value else { throw Failure.malformed }
            return address
        }
        guard outputAddresses.count == review.outputs.count else { throw Failure.malformed }
        self.review = review
        network = networkID == 1 ? "Mainnet" : "Testnet"
        self.reportedInput = reportedInput
        self.inputs = try inputItems.map { try Input($0) }
        guard self.inputs.count == Int(exactly: inputCount) else { throw Failure.malformed }
        validUntil = try Self.readSlot(items[4])
        validFrom = try Self.readSlot(items[5])
    }

    func signatureUR(vault: PrivateKeyVault, keyID: UUID) throws -> UR {
        var root = try vault.loadRoot(id: keyID)
        defer { root.resetBytes(in: root.startIndex..<root.endIndex) }
        let witness = try root.withUnsafeBytes { rootBuffer in
            try review.transactionHash.withUnsafeBytes { hashBuffer in
                let rootBytes = rootBuffer.bindMemory(to: UInt8.self)
                let hashBytes = hashBuffer.bindMemory(to: UInt8.self)
                return try Self.call(transaction: transaction, utxos: utxos) { tx, inputs, output in
                    cardano_ffi_sign_transfer(
                        tx.baseAddress, tx.count, inputs.baseAddress, inputs.count,
                        rootBytes.baseAddress, rootBytes.count, hashBytes.baseAddress, hashBytes.count,
                        output.baseAddress, output.count
                    )
                }
            }
        }
        var response = Map()
        if let requestID { response.insert(1, CBOR.tagged(37, .bytes(requestID))) }
        response.insert(2, CBOR.bytes(witness))
        return try UR(type: "cardano-signature", cbor: .map(response))
    }

    private static func readSlot(_ value: CBOR) throws -> UInt64? {
        switch value {
        case .null: nil
        case let .unsigned(slot): slot
        default: throw Failure.malformed
        }
    }

    private static func call(
        transaction: Data,
        utxos: Data,
        operation: (UnsafeBufferPointer<UInt8>, UnsafeBufferPointer<UInt8>, UnsafeMutableBufferPointer<UInt8>) -> Int32
    ) throws -> Data {
        guard !transaction.isEmpty, transaction.count <= 65_536, !utxos.isEmpty, utxos.count <= 65_536 else {
            throw Failure.malformed
        }
        var output = [UInt8](repeating: 0, count: 65_536)
        let count = transaction.withUnsafeBytes { txBuffer in
            utxos.withUnsafeBytes { inputsBuffer in
                output.withUnsafeMutableBufferPointer { outputBuffer in
                    operation(txBuffer.bindMemory(to: UInt8.self), inputsBuffer.bindMemory(to: UInt8.self), outputBuffer)
                }
            }
        }
        guard count > 0, count <= output.count else { throw Failure(status: count) }
        return Data(output.prefix(Int(count)))
    }
}
