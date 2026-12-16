//
//  MultiAccountsValidator.swift
//  CardanoOfflineSigner
//
//
import Foundation
import URKit

enum MultiAccountsValidator {

    static func isValid(_ ur: UR) -> Bool {
        guard ur.type == "crypto-multi-accounts",
              case .map(let root) = ur.cbor else {
            return false
        }

        guard let fingerprint = root.entries.first(where: {
            if case .unsigned(let key) = $0.key {
                return key == 1
            }
            return false
        }),
        case .unsigned(let fpValue) = fingerprint.value,
        fpValue <= UInt64(UInt32.max) else {
            return false
        }

        guard let accounts = root.entries.first(where: {
            if case .unsigned(let key) = $0.key {
                return key == 2
            }
            return false
        }),
        case .array(let items) = accounts.value,
        (1...25).contains(items.count) else {
            return false
        }

        for item in items {
            guard case .tagged(let tag, let inner) = item,
                  tag == 303,
                  case .map(let map) = inner else {
                return false
            }

            func field(_ number: UInt64) -> CBOR? {
                map.entries.first {
                    if case .unsigned(let key) = $0.key {
                        return key == number
                    }
                    return false
                }?.value
            }

            guard let publicKey = field(3),
                  case .bytes(let pk) = publicKey,
                  pk.count == 32 else {
                return false
            }

            guard let chainCode = field(4),
                  case .bytes(let cc) = chainCode,
                  cc.count == 32 else {
                return false
            }

            guard let path = field(6),
                  case .tagged(let pathTag, let pathValue) = path,
                  pathTag == 304,
                  case .map = pathValue else {
                return false
            }

        }

        return true
    }
}
