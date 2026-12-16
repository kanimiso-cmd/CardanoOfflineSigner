//
//  RealMultiAccountFactory.swift
//  CardanoOfflineSigner
//
//
import Foundation

enum RealMultiAccountsFactory {

    enum FactoryError: Error {
        case invalidAccountCount
        case invalidKeyLength
        case invalidPath
        case invalidEncoding
    }

    // MARK: - 最小限のCBORエンコーダー

    private static func header(
        major: UInt8,
        value: UInt64
    ) -> [UInt8] {

        let prefix = major << 5

        if value < 24 {
            return [prefix | UInt8(value)]
        }

        if value <= 0xFF {
            return [prefix | 24, UInt8(value)]
        }

        if value <= 0xFFFF {
            return [
                prefix | 25,
                UInt8((value >> 8) & 0xFF),
                UInt8(value & 0xFF)
            ]
        }

        if value <= 0xFFFF_FFFF {
            return [
                prefix | 26,
                UInt8((value >> 24) & 0xFF),
                UInt8((value >> 16) & 0xFF),
                UInt8((value >> 8) & 0xFF),
                UInt8(value & 0xFF)
            ]
        }

        return [
            prefix | 27,
            UInt8((value >> 56) & 0xFF),
            UInt8((value >> 48) & 0xFF),
            UInt8((value >> 40) & 0xFF),
            UInt8((value >> 32) & 0xFF),
            UInt8((value >> 24) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF)
        ]
    }

    private static func unsigned(_ value: UInt64) -> [UInt8] {
        header(major: 0, value: value)
    }

    private static func bytes(_ value: [UInt8]) -> [UInt8] {
        header(major: 2, value: UInt64(value.count)) + value
    }

    private static func text(_ value: String) -> [UInt8] {
        let data = Array(value.utf8)
        return header(major: 3, value: UInt64(data.count)) + data
    }

    private static func arrayHeader(_ count: Int) -> [UInt8] {
        header(major: 4, value: UInt64(count))
    }

    private static func mapHeader(_ count: Int) -> [UInt8] {
        header(major: 5, value: UInt64(count))
    }

    private static func tag(_ number: UInt64) -> [UInt8] {
        header(major: 6, value: number)
    }

    // MARK: - 導出パス

    private static func encodeKeyPath(
        purpose: UInt32,
        account: UInt32
    ) -> [UInt8] {

        // Tag 304: crypto-keypath
        // { 1: [purpose, true, 1815, true, account, true] }

        var data = tag(304)
        data += mapHeader(1)
        data += unsigned(1)
        data += arrayHeader(6)

        data += unsigned(UInt64(purpose))
        data.append(0xF5) // true = hardened

        data += unsigned(1815)
        data.append(0xF5)

        data += unsigned(UInt64(account))
        data.append(0xF5)

        return data
    }

    // MARK: - HDKey

    private static func encodeHDKey(
        _ account: CardanoAccountXPubProvider.AccountXPub
    ) throws -> [UInt8] {

        guard account.publicKey.count == 32,
              account.chainCode.count == 32 else {
            throw FactoryError.invalidKeyLength
        }

        guard
            (account.purpose == 1852 && account.accountIndex <= 23) ||
            (account.purpose == 1854 && account.accountIndex == 0)
        else {
            throw FactoryError.invalidPath
        }

        // Tag 303: crypto-hdkey
        // {
        //    3: publicKey,
        //    4: chainCode,
        //    6: tagged keypath
        // }

        var data = tag(303)
        data += mapHeader(3)

        data += unsigned(3)
        data += bytes(account.publicKey)

        data += unsigned(4)
        data += bytes(account.chainCode)

        data += unsigned(6)
        data += encodeKeyPath(
            purpose: account.purpose,
            account: account.accountIndex
        )

        return data
    }

    static func makeCBOR(
        accounts: [CardanoAccountXPubProvider.AccountXPub],
        fingerprint: UInt32,
        deviceName: String,
        deviceVersion: String
    ) throws -> Data {
        guard (1...25).contains(accounts.count) else {
            throw FactoryError.invalidAccountCount
        }

        // Root Map:
        // 1: master fingerprint
        // 2: array of HDKeys
        // 3: device name
        // 5: device version

        var cbor = mapHeader(4)

        cbor += unsigned(1)
        cbor += unsigned(UInt64(fingerprint))

        cbor += unsigned(2)
        cbor += arrayHeader(accounts.count)

        for account in accounts {
            cbor += try encodeHDKey(account)
        }

        cbor += unsigned(3)
        cbor += text(deviceName)

        cbor += unsigned(5)
        cbor += text(deviceVersion)

        return Data(cbor)
    }
}
