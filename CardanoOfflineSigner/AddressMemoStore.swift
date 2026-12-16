import Foundation

struct AddressMemoStore {
    let directory: URL
    private var file: URL { directory.appendingPathComponent("memos.json") }

    static func live() throws -> AddressMemoStore {
        let appSupport = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                     appropriateFor: nil, create: false)
        return AddressMemoStore(directory: appSupport.appendingPathComponent("CardanoAddressMemos", isDirectory: true))
    }

    func load() throws -> [String: String] {
        do {
            return try JSONDecoder().decode([String: String].self, from: Data(contentsOf: file))
        } catch CocoaError.fileReadNoSuchFile {
            return [:]
        }
    }

    func save(_ name: String, for address: String) throws -> [String: String] {
        var memos = try load()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        memos[address] = trimmed.isEmpty ? nil : trimmed
        var folder = directory
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var attributes = URLResourceValues()
        attributes.isExcludedFromBackup = true
        try folder.setResourceValues(attributes)
        try JSONEncoder().encode(memos).write(to: file, options: [.atomic, .completeFileProtection])
        return memos
    }

    func erase() throws {
        do {
            try FileManager.default.removeItem(at: file)
        } catch CocoaError.fileNoSuchFile {}
    }
}
