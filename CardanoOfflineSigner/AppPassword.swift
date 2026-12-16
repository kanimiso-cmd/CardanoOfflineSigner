import CommonCrypto
import Foundation
import Security

struct AppPasswordRecord: Codable {
    var salt: Data
    var verifier: Data
    var iterations: UInt32
    var failures: Int
    var allowsFaceID: Bool
    var erasePending: Bool? = nil
}

protocol AppPasswordStore {
    func load() throws -> AppPasswordRecord?
    func insert(_ record: AppPasswordRecord) throws
    func update(_ record: AppPasswordRecord) throws
    func delete() throws
}

enum AppPasswordError: Error {
    case invalidRecord
    case keychain(OSStatus)
    case derivationFailed(Int32)
}

struct KeychainAppPasswordStore: AppPasswordStore {
    var service = Bundle.main.bundleIdentifier ?? "org.example.cardanoofflinesigner"

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "startup-password-v1",
            kSecAttrSynchronizable as String: false
        ]
    }

    func load() throws -> AppPasswordRecord? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw AppPasswordError.keychain(status) }
        guard let data = item as? Data else { throw AppPasswordError.invalidRecord }
        return try JSONDecoder().decode(AppPasswordRecord.self, from: data)
    }

    func insert(_ record: AppPasswordRecord) throws {
        var request = query
        request[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        request[kSecValueData as String] = try JSONEncoder().encode(record)
        let status = SecItemAdd(request as CFDictionary, nil)
        guard status == errSecSuccess else { throw AppPasswordError.keychain(status) }
    }

    func update(_ record: AppPasswordRecord) throws {
        let changes = [kSecValueData as String: try JSONEncoder().encode(record)]
        let status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
        guard status == errSecSuccess else { throw AppPasswordError.keychain(status) }
    }

    func delete() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AppPasswordError.keychain(status)
        }
    }
}

struct AppPassword {
    static let lengths = 4...12
    static let maximumFailures = 5
    private static let saltSize = 16
    private static let verifierSize = 32
    private static let iterations: UInt32 = 600_000

    enum State: Equatable {
        case needsSetup
        case ready(remaining: Int, allowsFaceID: Bool)
        case locked
        case erasePending
    }

    enum Attempt: Equatable {
        case accepted
        case incorrect(remaining: Int)
        case invalidFormat
        case locked
        case erasePending
    }

    let store: any AppPasswordStore
    var eraseOnLimit = false

    static func isValid(_ password: String) -> Bool {
        let bytes = password.utf8
        return lengths.contains(bytes.count) && bytes.allSatisfy { (48...57).contains($0) }
    }

    func state() throws -> State {
        guard let record = try store.load() else { return .needsSetup }
        try Self.validate(record)
        if record.erasePending == true { return .erasePending }
        guard record.failures < Self.maximumFailures else { return .locked }
        return .ready(
            remaining: Self.maximumFailures - record.failures,
            allowsFaceID: record.allowsFaceID
        )
    }

    func setUp(_ password: String, confirmation: String, allowsFaceID: Bool) throws -> Bool {
        guard Self.isValid(password), password == confirmation else { return false }
        try store.insert(Self.newRecord(password, allowsFaceID: allowsFaceID))
        return true
    }

    func change(current: String, new: String, confirmation: String) throws -> Attempt {
        guard Self.isValid(new), new == confirmation else { return .invalidFormat }
        let result = try verify(current)
        guard result == .accepted else { return result }
        guard case .ready(_, let enabled) = try state() else { throw AppPasswordError.invalidRecord }
        // Replace the verifier in place. Never leave the keychain without a password.
        try store.update(Self.newRecord(new, allowsFaceID: enabled))
        return .accepted
    }

    func setFaceID(_ enabled: Bool) throws {
        guard var record = try store.load() else { throw AppPasswordError.invalidRecord }
        try Self.validate(record)
        guard record.failures < Self.maximumFailures, record.erasePending != true else {
            throw AppPasswordError.invalidRecord
        }
        record.allowsFaceID = enabled
        try store.update(record)
    }

    private static func newRecord(_ password: String, allowsFaceID: Bool) throws -> AppPasswordRecord {
        var salt = Data(count: Self.saltSize)
        let status = salt.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { throw AppPasswordError.keychain(status) }
        let verifier = try Self.derive(password, salt: salt, iterations: Self.iterations)
        return AppPasswordRecord(
            salt: salt,
            verifier: verifier,
            iterations: Self.iterations,
            failures: 0,
            allowsFaceID: allowsFaceID
        )
    }

    func verify(_ password: String) throws -> Attempt {
        guard Self.isValid(password) else { return .invalidFormat }
        guard var record = try store.load() else { throw AppPasswordError.invalidRecord }
        try Self.validate(record)
        if record.erasePending == true { return .erasePending }
        guard record.failures < Self.maximumFailures else { return .locked }

        let derived = try Self.derive(password, salt: record.salt, iterations: record.iterations)
        let difference = zip(derived, record.verifier).reduce(UInt8(0)) { result, bytes in
            result | (bytes.0 ^ bytes.1)
        }
        if difference == 0 {
            try clearFailures(record)
            return .accepted
        }

        record.failures += 1
        let remaining = Self.maximumFailures - record.failures
        if remaining == 0 && eraseOnLimit {
            record.erasePending = true
        }
        try store.update(record)
        if record.erasePending == true { return .erasePending }
        return remaining == 0 ? .locked : .incorrect(remaining: remaining)
    }

    func completeFaceIDAuthentication() throws -> Bool {
        guard let record = try store.load() else { return false }
        try Self.validate(record)
        guard record.allowsFaceID, record.failures < Self.maximumFailures else { return false }
        try clearFailures(record)
        return true
    }

    private func clearFailures(_ record: AppPasswordRecord) throws {
        guard record.failures > 0 else { return }
        var updated = record
        updated.failures = 0
        try store.update(updated)
    }

    private static func validate(_ record: AppPasswordRecord) throws {
        guard record.salt.count == saltSize, record.verifier.count == verifierSize,
              record.iterations == iterations, (0...maximumFailures).contains(record.failures),
              record.erasePending != true || record.failures == maximumFailures else {
            throw AppPasswordError.invalidRecord
        }
    }

    private static func derive(_ password: String, salt: Data, iterations: UInt32) throws -> Data {
        var result = Data(count: verifierSize)
        let status = result.withUnsafeMutableBytes { output in
            salt.withUnsafeBytes { saltBytes in
                password.withCString { bytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2), bytes, password.utf8.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations,
                        output.bindMemory(to: UInt8.self).baseAddress, output.count
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw AppPasswordError.derivationFailed(status) }
        return result
    }
}
