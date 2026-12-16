import CryptoKit
import Foundation
import Security

enum PrivateKeyVaultError: Error {
    case invalidName
    case invalidRoot
    case invalidRecord
    case encryptionFailed
    case missingEncryptionKey
    case keychain(OSStatus)
}

protocol VaultEncryptionKeyStore {
    func insert(_ key: Data, for id: UUID) throws
    func read(for id: UUID) throws -> Data?
    func delete(for id: UUID) throws
    func deleteAll() throws
}

struct KeychainVaultEncryptionKeyStore: VaultEncryptionKeyStore {
    let service: String

    private var serviceQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    private func query(for id: UUID) -> [String: Any] {
        var result = serviceQuery
        result[kSecAttrAccount as String] = id.uuidString
        return result
    }

    func insert(_ key: Data, for id: UUID) throws {
        var request = query(for: id)
        request[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        request[kSecValueData as String] = key
        let status = SecItemAdd(request as CFDictionary, nil)
        guard status == errSecSuccess else { throw PrivateKeyVaultError.keychain(status) }
    }

    func read(for id: UUID) throws -> Data? {
        var request = query(for: id)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw PrivateKeyVaultError.keychain(status) }
        guard let data = item as? Data, data.count == 32 else { throw PrivateKeyVaultError.invalidRecord }
        return data
    }

    func delete(for id: UUID) throws {
        try delete(matching: query(for: id))
    }

    func deleteAll() throws {
        try delete(matching: serviceQuery)
    }

    private func delete(matching query: [String: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PrivateKeyVaultError.keychain(status)
        }
    }
}

struct PrivateKeyVault {
    struct Entry: Identifiable {
        let id: UUID
        let name: String
    }

    private struct Record: Codable {
        let version: Int
        let id: UUID
        let name: String
        let ciphertext: Data
    }

    private static let version = 1
    private static let rootSize = 96
    let directory: URL
    let keys: any VaultEncryptionKeyStore

    static var liveKeyStore: KeychainVaultEncryptionKeyStore {
        let bundleID = Bundle.main.bundleIdentifier ?? "org.example.cardanoofflinesigner"
        return KeychainVaultEncryptionKeyStore(service: bundleID + ".vault-encryption-v1")
    }

    static func live() throws -> PrivateKeyVault {
        let appSupport = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask,
            appropriateFor: nil, create: true
        )
        return PrivateKeyVault(
            directory: appSupport.appendingPathComponent("CardanoPrivateKeys", isDirectory: true),
            keys: liveKeyStore
        )
    }

    func save(root: Data, name: String) throws -> Entry {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw PrivateKeyVaultError.invalidName }
        guard root.count == Self.rootSize else { throw PrivateKeyVaultError.invalidRoot }
        try prepareDirectory()

        let id = UUID()
        let encryptionKey = SymmetricKey(size: .bits256)
        let record = try seal(root, id: id, name: name, key: encryptionKey)

        // Write the ciphertext first so an interrupted save can only leave a record
        // without a key. A failed insertion also attempts to remove that record.
        try writeRecord(record)
        do {
            try keys.insert(encryptionKey.withUnsafeBytes { Data($0) }, for: id)
        } catch {
            try? removeRecord(id)
            throw error
        }
        return Entry(id: id, name: name)
    }

    func list() throws -> [Entry] {
        try prepareDirectory()
        let files = try FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]
        )
        return try files.compactMap { url -> Entry? in
            guard url.pathExtension == "json",
                  let id = UUID(uuidString: url.deletingPathExtension().lastPathComponent) else { return nil }
            do {
                return Entry(id: id, name: try readRecord(id).name)
            } catch is DecodingError {
                return Entry(id: id, name: appText("読み取れない鍵", "Unreadable key"))
            } catch PrivateKeyVaultError.invalidRecord {
                return Entry(id: id, name: appText("読み取れない鍵", "Unreadable key"))
            }
        }.sorted {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
        }
    }

    func loadRoot(id: UUID) throws -> Data {
        let record = try readRecord(id)
        return try open(record, key: encryptionKey(for: id))
    }

    func rename(id: UUID, name: String) throws {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw PrivateKeyVaultError.invalidName }
        let existing = try readRecord(id)
        guard name != existing.name else { return }

        // The name is authenticated as AES-GCM associated data. Re-seal with
        // the existing Keychain key and a fresh nonce before replacing the record.
        let key = try encryptionKey(for: id)
        var root = try open(existing, key: key)
        defer { root.resetBytes(in: root.startIndex..<root.endIndex) }
        try writeRecord(seal(root, id: id, name: name, key: key))
    }

    private func encryptionKey(for id: UUID) throws -> SymmetricKey {
        guard let encryptionKey = try keys.read(for: id) else {
            throw PrivateKeyVaultError.missingEncryptionKey
        }
        return SymmetricKey(data: encryptionKey)
    }

    private func seal(_ root: Data, id: UUID, name: String, key: SymmetricKey) throws -> Record {
        let sealed = try AES.GCM.seal(root, using: key, authenticating: associatedData(id: id, name: name))
        guard let ciphertext = sealed.combined else { throw PrivateKeyVaultError.encryptionFailed }
        return Record(version: Self.version, id: id, name: name, ciphertext: ciphertext)
    }

    private func writeRecord(_ record: Record) throws {
        try JSONEncoder().encode(record).write(to: recordURL(record.id), options: [.atomic, .completeFileProtection])
    }

    private func open(_ record: Record, key: SymmetricKey) throws -> Data {
        let sealed = try AES.GCM.SealedBox(combined: record.ciphertext)
        let root = try AES.GCM.open(
            sealed, using: key,
            authenticating: associatedData(id: record.id, name: record.name)
        )
        guard root.count == Self.rootSize else { throw PrivateKeyVaultError.invalidRoot }
        return root
    }

    func delete(id: UUID) throws {
        // Once this succeeds, a retry can still remove any remaining ciphertext.
        try keys.delete(for: id)
        try removeRecord(id)
    }

    func deleteAllRecords() throws {
        try removeIfPresent(directory)
    }

    private func prepareDirectory() throws {
        var folder = directory
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var attributes = URLResourceValues()
        attributes.isExcludedFromBackup = true
        try folder.setResourceValues(attributes)
    }

    private func recordURL(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString + ".json")
    }

    private func readRecord(_ id: UUID) throws -> Record {
        let record = try JSONDecoder().decode(Record.self, from: Data(contentsOf: recordURL(id)))
        guard record.version == Self.version, record.id == id else {
            throw PrivateKeyVaultError.invalidRecord
        }
        return record
    }

    private func removeRecord(_ id: UUID) throws {
        try removeIfPresent(recordURL(id))
    }

    private func removeIfPresent(_ url: URL) throws {
        do {
            try FileManager.default.removeItem(at: url)
        } catch let error as CocoaError where error.code == .fileNoSuchFile {
            return
        }
    }

    private func associatedData(id: UUID, name: String) -> Data {
        Data("CardanoPrivateKeyVault:\(Self.version):\(id.uuidString):\(name)".utf8)
    }
}
