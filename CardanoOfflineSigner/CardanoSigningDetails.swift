import Foundation
import URKit

extension CardanoSigningRequest {
    struct Delegation {
        enum Vote {
            case representative(String)
            case abstain
            case noConfidence
        }

        let account: UInt64
        let rewardAddress: String
        let deposit: UInt64
        let legacyDeposit: Bool
        let poolID: String?
        let vote: Vote?
        let withdrawal: UInt64
        let refund: UInt64
        let credential: Credential

        init(report: CBOR) throws {
            guard case let .array(row) = report, row.count == 10,
                  case let .unsigned(withdrawal) = row[8],
                  case let .unsigned(refund) = row[9],
                  case let .unsigned(account) = row[0], account < 0x8000_0000,
                  case let .unsigned(source) = row[1],
                  case let .bytes(stakeHash) = row[2], stakeHash.count == 28,
                  case let .text(address) = row[3],
                  case let .unsigned(deposit) = row[4],
                  row[5] == .true || row[5] == .false else { throw Failure.malformed }
            self.account = account
            rewardAddress = address
            self.deposit = deposit
            legacyDeposit = row[5] == .true
            switch row[6] {
            case .null: poolID = nil
            case let .text(pool) where pool.hasPrefix("pool1"): poolID = pool
            default: throw Failure.malformed
            }
            switch row[7] {
            case .null: vote = nil
            case .unsigned(2): vote = .abstain
            case .unsigned(3): vote = .noConfidence
            case let .text(id) where id.hasPrefix("drep1"): vote = .representative(id)
            default: throw Failure.malformed
            }
            self.withdrawal = withdrawal
            self.refund = refund
            credential = Credential(account: account, source: source, hash: stakeHash, role: 2)
            guard poolID != nil || vote != nil || deposit > 0 || refund > 0 || withdrawal > 0 else {
                throw Failure.malformed
            }
        }
    }

    struct Credential {
        let account: UInt64
        let source: UInt64
        let hash: Data
        let role: UInt64
    }

    struct Representative {
        let credential: Credential
        let id: String
        let kind: UInt64
        let amount: UInt64
        let anchorURL: String?
        let anchorHash: String?

        init(report: CBOR) throws {
            guard case let .array(row) = report, row.count == 8,
                  case let .unsigned(account) = row[0], account < 0x8000_0000,
                  case let .unsigned(source) = row[1],
                  case let .bytes(hash) = row[2], hash.count == 28,
                  case let .text(id) = row[3], id.hasPrefix("drep1"),
                  case let .unsigned(kind) = row[4], (16...18).contains(kind),
                  case let .unsigned(amount) = row[5], (kind == 18) == (amount == 0)
            else { throw Failure.malformed }
            credential = Credential(account: account, source: source, hash: hash, role: 3)
            self.id = id
            self.kind = kind
            self.amount = amount
            switch (row[6], row[7]) {
            case (.null, .null):
                anchorURL = nil
                anchorHash = nil
            case let (.text(url), .bytes(digest)) where digest.count == 32 && kind != 17:
                anchorURL = url
                anchorHash = digest.map { String(format: "%02x", $0) }.joined()
            default: throw Failure.malformed
            }
        }
    }

    // Only policy keys need a wallet-supplied index. Rust checks each hash
    // against a native minting script and the derived key before signing.
    struct Hints {
        let inputs: Data
        let certificates: [(Data, CBOR, CBOR?)]

        init(_ hints: [CBOR], utxos: Data) throws {
            var policies: [CBOR] = []
            var others: [(Data, CBOR, CBOR?)] = []
            for hint in hints {
                guard case let .tagged(2204, .map(key)) = hint, key.count == 2,
                      case let .bytes(hash)? = key.get(1), hash.count == 28,
                      case let .tagged(304, .map(path))? = key.get(2),
                      path.entries.allSatisfy({ [.unsigned(1), .unsigned(2), .unsigned(3)].contains($0.key) }),
                      case let .array(parts)? = path.get(1),
                      path.get(3).map({ $0 == .unsigned(UInt64(parts.count / 2)) }) ?? true
                else { throw Failure.wrongKey }
                if parts.count == 6, case let .unsigned(index) = parts[4],
                   index < 0x8000_0000,
                   parts == [.unsigned(1855), .true, .unsigned(1815), .true, .unsigned(index), .true] {
                    policies.append(.array([.unsigned(index), .bytes(hash), path.get(2) ?? .null]))
                } else {
                    others.append((hash, .array(parts), path.get(2)))
                }
            }
            certificates = others
            if policies.isEmpty {
                inputs = utxos
            } else {
                var envelope = Map()
                envelope.insert(1, CBOR.bytes(utxos))
                envelope.insert(2, CBOR.array(policies))
                inputs = CBOR.map(envelope).cborData
            }
        }

        func validate(_ allowed: [Credential?]) throws {
            for (hash, path, source) in certificates {
                let valid = allowed.compactMap { $0 }.contains { key in
                    let expected: CBOR = .array([.unsigned(1852), .true, .unsigned(1815), .true,
                                                 .unsigned(key.account), .true, .unsigned(key.role), .false,
                                                 .unsigned(0), .false])
                    return hash == key.hash && path == expected && (source == nil || source == .unsigned(key.source))
                }
                guard valid else { throw Failure.wrongKey }
            }
        }
    }

    struct Detail {
        enum Kind: String {
            case drepVoter, otherVoter, voteYes, voteNo, voteAbstain, governanceAnchor
            case proposal, proposalDeposit, proposalReturn, treasury, donation
            case mint, burn, scriptReference, scriptOutput, scriptInput, datumHash, inlineDatum, required, existingKey
            case native, nativeKey, policyKey, plutus, datum, spend, unknownSpend, policy, rewardScript, integrity
            case collateralOnly, collateralKey, collateralSum, unknownInput
            case loss, collateral, reference, returnAddress, returnAmount, returnToken
        }
        let kind: Kind
        let value: String

        init(_ item: CBOR) throws {
            guard case let .array(row) = item, row.count == 2,
                  case let .text(code) = row[0], let kind = Kind(rawValue: code),
                  case let .text(value) = row[1] else { throw Failure.malformed }
            self.kind = kind
            if [.loss, .returnAmount, .collateralSum, .proposalDeposit, .treasury, .donation].contains(kind) {
                guard let number = UInt64(value) else { throw Failure.malformed }
                self.value = "\(CardanoTransactionReview.formatADA(number)) ADA"
            } else {
                self.value = value
            }
        }
    }

    struct Metadata {
        struct Entry: Identifiable {
            let id: UInt64
            let value: String
        }
        let hash: String
        let entries: [Entry]

        init(report: CBOR) throws {
            guard case let .array(row) = report, row.count == 2,
                  case let .bytes(digest) = row[0], digest.count == 32,
                  case let .array(items) = row[1], !items.isEmpty else { throw Failure.malformed }
            hash = digest.map { String(format: "%02x", $0) }.joined()
            entries = try items.map { item in
                guard case let .array(pair) = item, pair.count == 2,
                      case let .unsigned(label) = pair[0], case let .bytes(raw) = pair[1],
                      let value = String(data: raw, encoding: .utf8) else { throw Failure.malformed }
                return Entry(id: label, value: value)
            }
        }
    }
}
