import CardanoRustBridge
import Foundation
import URKit

enum SigningMode: String {
    case safe, normal

    static let preference = "transactionSigningMode"

    static func current(in preferences: UserDefaults) -> Self {
        preferences.object(forKey: preference) as? String == Self.normal.rawValue ? .normal : .safe
    }

    var bridgeValue: UInt8 { self == .safe ? 0 : 1 }
    var title: String {
        self == .safe ? appText("セーフモード", "Safe Mode") : appText("通常モード", "Normal Mode")
    }
}

struct CardanoSigningRequest {
    enum Failure: Error, Equatable {
        case malformed, unsupported, safeMode, modeChanged, inputs, wrongKey, changed, expired, signing

        case existingSignature, redeemerPurpose, scriptWitness, datumMismatch, collateral
        case withdrawal, missingScriptData, nativeScript, keyHints, reviewMismatch
        case scriptRewardAmount, rewardRedeemer, emptyKeyReward
        case bootstrapWitness, duplicateWitness, alreadySigned, placeholderWitness

        case bodyInputs, utxoRecord, duplicateInput, unrelatedInput, networkMismatch
        case inputSource, inputAddress, collateralBalance, incompleteCollateral, collateralKey
        case inputAmount, inputPath, amountOverflow, referenceConflict
        case spendIndex, mintRedeemer, missingSpend, extraPlutus
        case missingInputs(required: Int, matched: Int)

        var message: String {
            switch self {
            case .malformed: appText("署名要求の形式が不正です。", "The signing request is malformed.")
            case .unsupported: appText("この取引には署名未対応の項目が含まれています。（S02）", "This transaction includes unsupported fields. (S02)")
            case .existingSignature:
                appText("取引本体に対して既存の鍵署名を検証できません。（S08）",
                        "An existing signature could not be verified against this transaction body. (S08)")
            case .redeemerPurpose:
                appText("このスクリプトの実行目的には対応していません。（S09）",
                        "This script execution purpose is not supported. (S09)")
            case .scriptWitness:
                appText("必要なスクリプトを添付データで確認できず、参照入力もありません。（S10）",
                        "Required scripts are missing or mismatched and there are no reference inputs. (S10)")
            case .spendIndex:
                appText("実行データの入力番号が重複、範囲外、または支払い鍵の入力を指しています。（S40）",
                        "A spend redeemer index is duplicated, out of range or points to a payment key input. (S40)")
            case .mintRedeemer:
                appText("トークンの発行・焼却ポリシーと実行データが対応していません。（S41）",
                        "Mint or burn policies do not match their redeemers. (S41)")
            case .missingSpend:
                appText("明細のあるスクリプト入力に必要な実行データがありません。（S42）",
                        "A reported script input is missing its spend redeemer. (S42)")
            case .extraPlutus:
                appText("取引の実行対象に対応しないPlutusスクリプトが添付されています。（S43）",
                        "The transaction contains extra Plutus scripts that cannot be matched to its operations. (S43)")
            case .datumMismatch:
                appText("添付されたDatumと、出力または取引本体のハッシュを照合できません。（S11）",
                        "Cannot verify the attached datums against the outputs and transaction body. (S11)")
            case .collateral:
                appText("担保の指定がないか、実行内容と担保の指定が一致しません。（S12）",
                        "Collateral is missing or inconsistent with script execution. (S12)")
            case .withdrawal:
                appText("この報酬引き出し形式には対応していません。（S13）",
                        "This withdrawal format is not supported. (S13)")
            case .missingScriptData:
                appText("署名要求に必要なスクリプトデータまたはハッシュがありません。（S14）",
                        "Required script data or its hash is missing from the signing request. (S14)")
            case .nativeScript:
                appText("このネイティブスクリプトは発行ポリシーとして確認できません。（S15）",
                        "Cannot verify this native script as a minting policy. (S15)")
            case .keyHints:
                appText("署名鍵の指定形式または件数に対応していません。（S16）",
                        "Unsupported format or number of signing key hints. (S16)")
            case .reviewMismatch:
                appText("取引本体と確認画面の項目が一致しません。（S17）",
                        "The transaction fields do not match the review. (S17)")
            case .scriptRewardAmount:
                appText("スクリプト型の報酬アドレスでは、0 ADAの実行要求のみ対応しています。（S18）",
                        "Script reward accounts are supported only for zero ADA withdrawals. (S18)")
            case .rewardRedeemer:
                appText("報酬欄のスクリプトに対応する実行データが不足しているか、一致しません。（S19）",
                        "Withdrawal redeemers are missing or do not match the script reward accounts. (S19)")
            case .emptyKeyReward:
                appText("ステーク鍵による0 ADAの報酬引き出しには対応していません。（S20）",
                        "Zero ADA withdrawals using a stake key are not supported. (S20)")
            case .bootstrapWitness:
                appText("Byron形式の署名欄には対応していません。（S21）",
                        "Byron bootstrap witnesses are not supported. (S21)")
            case .duplicateWitness:
                appText("同じ公開鍵の署名が重複しています。（S22）",
                        "Multiple signatures use the same public key. (S22)")
            case .alreadySigned:
                appText("この鍵で追加できる署名はすべて含まれています。（S23）",
                        "All signatures this key can add are already present. (S23)")
            case .placeholderWitness:
                appText("署名要求にすべての値がゼロの仮署名が含まれています。（S24）",
                        "The signing request includes an all-zero placeholder signature. (S24)")
            case .safeMode:
                appText("この取引に署名するにはセーフモードを解除する必要があります。",
                        "To sign this transaction, you need to turn off Safe Mode.")
            case .modeChanged:
                appText("署名モードが変わりました。取引をキャンセルしてQRを読み直してください。", "Signing mode changed. Cancel and scan the QR code again.")
            case .inputs:
                appText("入力明細のADAの合計が、手数料や報酬などを含む取引の収支と一致しません。（S03）",
                        "Reported ADA inputs do not balance with outputs, fees, rewards and other adjustments. (S03)")
            case .bodyInputs:
                appText("取引本体の消費入力を正しく照合できません。（S25）",
                        "Could not verify the spending inputs in the transaction body. (S25)")
            case .utxoRecord:
                appText("QRの入力明細（UTxO）の形式または件数に対応していません。（S26）",
                        "Unsupported QR input record format or count. (S26)")
            case let .missingInputs(required, matched):
                if matched > 0 && matched < required {
                    appText("入力\(required)件のうち、明細があるのは\(matched)件です。セーフモードでは署名できません。通常モードで部分署名を検討できますが、支出総額は確認できません。（S27）",
                            "The QR covers \(matched) of \(required) inputs. Safe Mode requires all inputs. Partial signing may be available in Normal Mode, but total spending is unknown. (S27)")
                } else if required > 0 && matched == 0 {
                    appText("消費する入力\(required)件のうち、QRの明細と一致したのは\(matched)件です。残りの金額を確認できないため署名できません。（S27）",
                            "The QR matches \(matched) of \(required) spending inputs. Cannot sign without the remaining amounts. (S27)")
                } else {
                    appText("消費する入力の明細がQRに不足しています。（S27）", "Spending input records are missing from the QR. (S27)")
                }
            case .duplicateInput:
                appText("QRに同じ入力明細が複数あります。（S28）",
                        "The QR contains a duplicate input record. (S28)")
            case .unrelatedInput:
                appText("取引本体の消費・担保・参照のいずれにも該当しない入力明細があります。（S29）",
                        "A QR record matches no spending, collateral or reference input. (S29)")
            case .networkMismatch:
                appText("取引内のネットワークが一致しません。（S30）",
                        "The transaction contains conflicting networks. (S30)")
            case .inputSource:
                appText("入力明細の鍵識別子が一致しません。（S31）",
                        "The input records have different key fingerprints. (S31)")
            case .inputAddress:
                appText("入力明細のアドレスを確認できません。（S32）",
                        "Could not verify an input address. (S32)")
            case .collateralBalance:
                appText("担保入力の合計が、担保額と返却額の合計に一致しません。（S33）",
                        "Collateral inputs do not match the declared collateral plus the return amount. (S33)")
            case .incompleteCollateral:
                appText("担保専用の入力明細が一部不足しています。（S34）",
                        "Some collateral input records are missing. (S34)")
            case .collateralKey:
                appText("担保入力に支払い鍵のアドレスが必要です。（S35）",
                        "A collateral input requires a payment key address. (S35)")
            case .inputAmount:
                appText("入力明細のADA金額を読み取れません。（S36）",
                        "Could not read an ADA amount in the QR input records. (S36)")
            case .inputPath:
                appText("入力明細の支払い鍵の導出パスまたは鍵識別子を確認できません。（S37）",
                        "Could not verify a payment key path or key fingerprint. (S37)")
            case .amountOverflow:
                appText("ADAの合計が計算できる範囲を超えています。（S38）",
                        "The ADA total exceeds the supported range. (S38)")
            case .referenceConflict:
                appText("参照専用の入力が消費入力または担保にも指定されています。（S39）",
                        "A reference input is also listed as a spending or collateral input. (S39)")
            case .wrongKey: appText("選択した秘密鍵は、この署名要求の鍵と一致しません。", "The selected key does not match this signing request.")
            case .changed: appText("確認した取引と署名対象が一致しません。", "The transaction differs from the one you reviewed.")
            case .expired: appText("有効期限切れ", "Expired")
            case .signing: appText("取引の署名を生成できませんでした。", "Could not sign the transaction.")
            }
        }

        init(status: Int32, output: [UInt8] = []) {
            switch status {
            case -1: self = .malformed
            case -2: self = .unsupported
            case -3: self = .inputs
            case -4: self = .wrongKey
            case -5: self = .changed
            case -7: self = .safeMode
            case -8: self = .existingSignature
            case -9: self = .redeemerPurpose
            case -10: self = .scriptWitness
            case -11: self = .datumMismatch
            case -12: self = .collateral
            case -13: self = .withdrawal
            case -14: self = .missingScriptData
            case -15: self = .nativeScript
            case -18: self = .scriptRewardAmount
            case -19: self = .rewardRedeemer
            case -20: self = .emptyKeyReward
            case -21: self = .bootstrapWitness
            case -22: self = .duplicateWitness
            case -23: self = .alreadySigned
            case -24: self = .placeholderWitness
            case -25: self = .bodyInputs
            case -26: self = .utxoRecord
            case -27:
                let required = output.count >= 4 ? Int(output[0]) | (Int(output[1]) << 8) : 0
                let matched = output.count >= 4 ? Int(output[2]) | (Int(output[3]) << 8) : 0
                self = .missingInputs(required: required, matched: matched)
            case -28: self = .duplicateInput
            case -29: self = .unrelatedInput
            case -30: self = .networkMismatch
            case -31: self = .inputSource
            case -32: self = .inputAddress
            case -33: self = .collateralBalance
            case -34: self = .incompleteCollateral
            case -35: self = .collateralKey
            case -36: self = .inputAmount
            case -37: self = .inputPath
            case -38: self = .amountOverflow
            case -39: self = .referenceConflict
            case -40: self = .spendIndex
            case -41: self = .mintRedeemer
            case -42: self = .missingSpend
            case -43: self = .extraPlutus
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

    let reviewID = UUID()
    let review: CardanoTransactionReview
    let network: String
    let reportedInput: UInt64
    let inputs: [Input]
    var inputCount: Int { inputs.count }
    let validUntil: UInt64?
    let validFrom: UInt64?
    // The upper bound is exclusive. Network ID 0 alone cannot distinguish
    // Preview, Preprod and other networks with different slot origins.
    var expiresAt: Date? {
        guard network == "Mainnet", let validUntil else { return nil }
        return Self.mainnetSlotStart(validUntil)
    }

    static func mainnetSlotStart(_ slot: UInt64) -> Date? {
        // Mainnet Shelley transition, after 4,492,800 twenty-second Byron slots.
        let shelleySlot: UInt64 = 4_492_800
        let shelleyTime: TimeInterval = 1_596_059_091
        let seconds = slot < shelleySlot
            ? shelleyTime - Double(shelleySlot - slot) * 20
            : shelleyTime + Double(slot - shelleySlot)
        // Keep untrusted, far-future slots outside the date formatter.
        guard seconds < 253_402_300_800 else { return nil }
        return Date(timeIntervalSince1970: seconds)
    }

    func isExpired(at now: Date = .now) -> Bool {
        guard let expiresAt else { return false }
        return now >= expiresAt
    }

    let outputAddresses: [String]
    let delegation: Delegation?
    let metadata: Metadata?
    let representative: Representative?
    let details: [Detail]
    private static let partialMode: UInt8 = 0x81
    var missingInputCount: Int { details.filter { $0.kind == .unknownInput }.count }
    var isPartial: Bool { missingInputCount > 0 }
    var hasUnknownSpend: Bool { details.contains { $0.kind == .unknownSpend } }
    var partialWarning: String {
        let warning = appText("入力\(inputCount + missingInputCount)件のうち\(missingInputCount)件は金額・資産・所有者が不明です。自分の支出総額は確認できません。部分署名でも取引全体を承認するため、同じ鍵で使える別のADAやトークンも失うおそれがあります。",
                "Amounts, assets and ownership are unknown for \(missingInputCount) of \(inputCount + missingInputCount) inputs. Your total spending cannot be verified. A partial signature authorizes the entire transaction and may also spend other ADA or tokens controlled by the same key.")
        guard hasUnknownSpend else { return warning }
        return warning + "\n\n" + appText(
            "明細のない入力に実行データが指定されています。どのスクリプトが実行されるかは確認できません。",
            "An unreported input has a spend redeemer. The script it will run cannot be verified.")
    }
    var advanced: Bool { representative != nil || !details.isEmpty }

    let mode: SigningMode
    private let preferences: UserDefaults
    var modeIsCurrent: Bool { mode == SigningMode.current(in: preferences) }

    private let requestID: Data?
    private let transaction: Data
    private let utxos: Data

    init(ur: UR, preferences: UserDefaults = .standard) throws {
        let mode = SigningMode.current(in: preferences)
        self.mode = mode
        self.preferences = preferences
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
        guard case let .array(hints) = fields.get(4) ?? .array([]), hints.count <= 20 else {
            throw Failure.keyHints
        }
        if let origin = fields.get(5) {
            guard case let .text(value) = origin, value.utf8.count <= 256 else { throw Failure.malformed }
        }

        self.transaction = transaction
        let keys = try Hints(hints, utxos: inputs.cborData)
        utxos = keys.inputs
        func reviewReport(_ value: UInt8) throws -> Data {
            try Self.call(transaction: transaction, utxos: keys.inputs) { tx, inputs, output in
                cardano_ffi_review_transfer_in_mode(value, tx.baseAddress, tx.count, inputs.baseAddress,
                                                   inputs.count, output.baseAddress, output.count)
            }
        }
        let report: Data
        let expectedMissing: Int
        do {
            report = try reviewReport(mode.bridgeValue)
            expectedMissing = 0
        } catch let Failure.missingInputs(required, matched)
                    where mode == .normal && matched > 0 && matched < required {
            report = try reviewReport(Self.partialMode)
            expectedMissing = required - matched
        }
        guard case let .array(items) = try CBOR(report), items.count == 12,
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
        delegation = items[7] == .null ? nil : try Delegation(report: items[7])
        metadata = items[8] == .null ? nil : try Metadata(report: items[8])
        representative = items[9] == .null ? nil : try Representative(report: items[9])
        guard case let .array(rows) = items[10] else { throw Failure.malformed }
        details = try rows.map { try Detail($0) }
        guard details.filter({ $0.kind == .unknownInput }).count == expectedMissing,
              details.filter({ $0.kind == .unknownSpend }).count <= expectedMissing else {
            throw Failure.reviewMismatch
        }
        let voter: Credential?
        if items[11] == .null {
            voter = nil
        } else {
            guard case let .array(fields) = items[11], fields.count == 3,
                  case let .unsigned(account) = fields[0], account < 0x8000_0000,
                  case let .unsigned(source) = fields[1],
                  case let .bytes(hash) = fields[2], hash.count == 28,
                  details.contains(where: { $0.kind == .drepVoter }) else { throw Failure.malformed }
            voter = Credential(account: account, source: source, hash: hash, role: 3)
        }
        try keys.validate([delegation?.credential, representative?.credential, voter])
        let stakeCert = delegation.map { $0.deposit > 0 || $0.refund > 0 || $0.poolID != nil || $0.vote != nil } ?? false
        let hasWithdrawals = (delegation?.withdrawal ?? 0) > 0 || details.contains { $0.kind == .rewardScript }
        guard review.bodyFieldKeys.contains(4) == (stakeCert || representative != nil),
              review.bodyFieldKeys.contains(5) == hasWithdrawals,
              review.bodyFieldKeys.contains(7) == (metadata != nil),
              review.bodyFieldKeys.contains(9) == details.contains(where: { $0.kind == .mint || $0.kind == .burn }),
              review.bodyFieldKeys.contains(17) == details.contains(where: { $0.kind == .loss })
        else { throw Failure.reviewMismatch }
        self.review = review
        network = networkID == 1 ? "Mainnet" : "Testnet"
        self.reportedInput = reportedInput
        let nonSpending = Set(details.filter { $0.kind == .collateralOnly || $0.kind == .reference }.map(\.value))
        let allInputs = try inputItems.map { try Input($0) }
        self.inputs = allInputs.filter { !nonSpending.contains($0.id) }
        guard self.inputs.count == Int(exactly: inputCount) else { throw Failure.malformed }
        validUntil = try Self.readSlot(items[4])
        validFrom = try Self.readSlot(items[5])
    }

    func signatureUR(vault: PrivateKeyVault, keyID: UUID, partialConsent: UUID? = nil) throws -> UR {
        guard partialConsent == (isPartial ? reviewID : nil) else { throw Failure.changed }
        guard modeIsCurrent else { throw Failure.modeChanged }
        guard !isExpired() else { throw Failure.expired }
        var root = try vault.loadRoot(id: keyID)
        defer { root.resetBytes(in: root.startIndex..<root.endIndex) }
        guard modeIsCurrent else { throw Failure.modeChanged }
        guard !isExpired() else { throw Failure.expired }
        let witness = try root.withUnsafeBytes { rootBuffer in
            try review.transactionHash.withUnsafeBytes { hashBuffer in
                let rootBytes = rootBuffer.bindMemory(to: UInt8.self)
                let hashBytes = hashBuffer.bindMemory(to: UInt8.self)
                return try Self.call(transaction: transaction, utxos: utxos) { tx, inputs, output in
                    cardano_ffi_sign_transfer_in_mode(
                        isPartial ? Self.partialMode : mode.bridgeValue,
                        tx.baseAddress, tx.count, inputs.baseAddress, inputs.count,
                        rootBytes.baseAddress, rootBytes.count, hashBytes.baseAddress, hashBytes.count,
                        output.baseAddress, output.count
                    )
                }
            }
        }
        guard modeIsCurrent else { throw Failure.modeChanged }
        guard !isExpired() else { throw Failure.expired }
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
        guard count > 0, count <= output.count else { throw Failure(status: count, output: output) }
        return Data(output.prefix(Int(count)))
    }
}
