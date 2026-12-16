//
//  Untitled.swift
//  CardanoOfflineSigner
//
//
import Foundation

enum CardanoMigrationRequestError: Error {
    case invalidFormat
    case invalidPublicKeyLength
    case unsupportedVersion
    case unsupportedSuite
}

struct CardanoMigrationRequestCBOR {

    let session: CardanoMigrationSession
    let recipientPublicKey: Data

    static let publicKeySize = 1216

    init(
        session: CardanoMigrationSession,
        recipientPublicKey: Data
    ) throws {
        guard recipientPublicKey.count == Self.publicKeySize else {
            throw CardanoMigrationRequestError.invalidPublicKeyLength
        }

        self.session = session
        self.recipientPublicKey = recipientPublicKey
    }

    // 固定形式のCBOR配列:
    // [version, suiteID, sessionID, publicKey]
    //
    // ここでは正規形の短い構造だけを生成する。
    func encode() -> Data {
        var result = Data()

        result.append(0x84) // array(4)

        // UInt16を固定の3バイト表現で保存
        Self.appendUInt16(session.version, to: &result)
        Self.appendUInt16(session.suite.rawValue, to: &result)

        // bytes(32)
        result.append(0x58)
        result.append(0x20)
        result.append(session.sessionID)

        // bytes(1216)
        result.append(0x59)
        result.append(0x04)
        result.append(0xC0)
        result.append(recipientPublicKey)

        return result
    }

    private static func appendUInt16(
        _ value: UInt16,
        to data: inout Data
    ) {
        data.append(0x19)
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    // 独自の制限付きCBORデコーダ。
    // 任意のCBORを受け付けず、上記の固定形式だけを許可。
    static func decode(
        _ data: Data
    ) throws -> CardanoMigrationRequestCBOR {

        // 1 + 3 + 3 + 2 + 32 + 3 + 1216
        guard data.count == 1260 else {
            throw CardanoMigrationRequestError.invalidFormat
        }

        let bytes = [UInt8](data)

        guard bytes[0] == 0x84,
              bytes[1] == 0x19,
              bytes[4] == 0x19,
              bytes[7] == 0x58,
              bytes[8] == 0x20,
              bytes[41] == 0x59,
              bytes[42] == 0x04,
              bytes[43] == 0xC0
        else {
            throw CardanoMigrationRequestError.invalidFormat
        }

        let version =
            (UInt16(bytes[2]) << 8) | UInt16(bytes[3])

        let suiteID =
            (UInt16(bytes[5]) << 8) | UInt16(bytes[6])

        guard version ==
                CardanoMigrationSession.supportedVersion else {
            throw CardanoMigrationRequestError.unsupportedVersion
        }

        guard let suite = CardanoMigrationSuite(
            rawValue: suiteID
        ) else {
            throw CardanoMigrationRequestError.unsupportedSuite
        }

        let sessionID = Data(bytes[9..<41])
        let publicKey = Data(bytes[44..<1260])

        let session = try CardanoMigrationSession(
            version: version,
            suite: suite,
            sessionID: sessionID
        )

        return try CardanoMigrationRequestCBOR(
            session: session,
            recipientPublicKey: publicKey
        )
    }
}
