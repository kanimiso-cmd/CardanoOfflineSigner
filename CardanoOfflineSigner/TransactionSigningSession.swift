import Combine
import Foundation
import URKit

@MainActor
final class TransactionSigningSession: ObservableObject {
    struct Pending {
        let request: CardanoSigningRequest
        let keys: [PrivateKeyVault.Entry]
    }

    @Published private(set) var pending: Pending?
    @Published private(set) var selectingKey = false
    @Published var keyID: UUID?
    @Published private(set) var response: UR?
    @Published private(set) var errorMessage: String?
    @Published private(set) var waitingForFaceID = false
    @Published private(set) var approvedKeyID: UUID?
    private var operation = UUID()
    private let openVault: () throws -> PrivateKeyVault

    convenience init() {
        self.init(openVault: { try PrivateKeyVault.live() })
    }

    init(openVault: @escaping () throws -> PrivateKeyVault) {
        self.openVault = openVault
    }

    var keepDuringFaceID: Bool { waitingForFaceID || approvedKeyID != nil }

    func begin(_ request: CardanoSigningRequest) {
        cancel()
        do {
            let keys = try openVault().list()
            pending = Pending(request: request, keys: keys)
        } catch {
            pending = Pending(request: request, keys: [])
            errorMessage = appText("保管庫の一覧を読み込めませんでした。", "Could not load the vault.")
        }
    }

    func startApproval() {
        guard let pending, !selectingKey, response == nil else { return }
        selectingKey = true
        keyID = pending.keys.count == 1 ? pending.keys.first?.id : nil
    }

    func backToReview() {
        operation = UUID()
        selectingKey = false
        keyID = nil
        approvedKeyID = nil
        waitingForFaceID = false
        errorMessage = nil
    }

    func approvePassword(_ value: String, authentication: StartupAuthentication) {
        guard selectingKey, response == nil, !keepDuringFaceID, let keyID,
              pending?.keys.contains(where: { $0.id == keyID }) == true else { return }
        apply(authentication.authorizeWithAppPassword(value), keyID: keyID)
    }

    func approveFaceID(authentication: StartupAuthentication) async {
        guard selectingKey, response == nil, !keepDuringFaceID, let keyID,
              pending?.keys.contains(where: { $0.id == keyID }) == true else { return }
        let attempt = operation
        waitingForFaceID = true
        errorMessage = nil
        let authorization = await authentication.authorizeSigningWithFaceID()
        guard operation == attempt else { return }
        apply(authorization, keyID: keyID)
        waitingForFaceID = false
    }

    func finishApproved() {
        guard selectingKey, response == nil, let pending, let approvedKeyID, approvedKeyID == keyID else { return }
        self.approvedKeyID = nil
        do {
            response = try pending.request.signatureUR(vault: openVault(), keyID: approvedKeyID)
        } catch let failure as CardanoSigningRequest.Failure {
            errorMessage = failure.message
        } catch {
            errorMessage = appText("保管庫の秘密鍵を読み出せませんでした。", "Could not read the private key from the vault.")
        }
    }

    func cancel() {
        backToReview()
        pending = nil
        response = nil
    }

    private func apply(_ result: StartupAuthentication.Authorization, keyID: UUID) {
        switch result {
        case .approved:
            errorMessage = nil
            approvedKeyID = keyID
        case let .rejected(message):
            errorMessage = message
        }
    }
}
