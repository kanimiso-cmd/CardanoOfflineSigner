//
//  CardanoMigrationApprovalGate.swift
//  CardanoOfflineSigner
//
//
import Foundation

enum CardanoMigrationApprovalError: Error {
    case noPendingRequest
    case invalidConfirmationCode
    case fingerprintMismatch
}

struct CardanoMigrationApprovalGate {

    private var pendingRequest: Data?
    private var expectedFingerprint: String?
    private var approved = false

    // 新しいQRを受け取ったら必ず承認をリセットする。
    mutating func setRequest(
        _ request: CardanoMigrationRequestCBOR
    ) {
        approved = false
        pendingRequest = request.encode()
        expectedFingerprint = CardanoMigrationFingerprint.encode(
            CardanoMigrationFingerprint.calculate(request: request)
        )
    }

    // 移行先端末の画面に表示された確認コードを
    // ユーザーが移行元端末に入力する。
    mutating func approve(
        destinationCode: String
    ) throws {
        approved = false

        guard pendingRequest != nil,
              let expectedFingerprint else {
            throw CardanoMigrationApprovalError.noPendingRequest
        }

        guard let normalized = CardanoMigrationFingerprint.normalize(destinationCode) else {
            throw CardanoMigrationApprovalError.invalidConfirmationCode
        }

        guard normalized == expectedFingerprint else {
            throw CardanoMigrationApprovalError
                .fingerprintMismatch
        }

        approved = true
    }

    // 承認したQRと同一の要求に限って許可。
    func canTransfer(
        for request: CardanoMigrationRequestCBOR
    ) -> Bool {
        guard approved,
              let pendingRequest else {
            return false
        }

        return pendingRequest == request.encode()
    }

    // キャンセル、完了、タイムアウト時に呼ぶ。
    mutating func invalidate() {
        approved = false
        pendingRequest = nil
        expectedFingerprint = nil
    }
}
