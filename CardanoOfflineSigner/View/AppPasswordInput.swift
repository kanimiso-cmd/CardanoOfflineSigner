// A layout belongs to one editing session, never to a SwiftUI body evaluation.
struct AppPasswordInput {
    enum Field { case password, current, new, confirmation }

    private(set) var active: Field?
    private(set) var digits: [Int] = []
    private(set) var mismatch = false
    private var values: [Field: String] = [:]

    subscript(_ field: Field) -> String { values[field, default: ""] }

    var canConfirm: Bool {
        guard let active else { return false }
        return AppPassword.isValid(self[active])
    }

    var newPasswordMatches: Bool {
        AppPassword.isValid(self[.new]) && self[.new] == self[.confirmation]
    }

    mutating func focus(_ field: Field) {
        guard field != active else { return }
        active = field
        let previousDigits = digits
        repeat {
            digits = (0...9).shuffled()
        } while digits == previousDigits
    }

    mutating func close() { active = nil }

    mutating func append(_ digit: Int) {
        guard let active, (0...9).contains(digit),
              self[active].count < AppPassword.lengths.upperBound else { return }
        if active == .new { values[.confirmation] = nil }
        values[active, default: ""].append(contentsOf: String(digit))
        mismatch = false
    }

    mutating func backspace() {
        guard let active, !self[active].isEmpty else { return }
        if active == .new { values[.confirmation] = nil }
        values[active]?.removeLast()
        mismatch = false
    }

    mutating func clear() {
        values.removeAll()
        mismatch = false
        close()
    }

    mutating func retry(_ field: Field = .password) {
        values[field] = nil
        close()
        focus(field)
    }

    // Only a completed entry can trigger a caller's submit action.
    mutating func confirm() -> Bool {
        guard let active, canConfirm else { return false }
        switch active {
        case .current where !newPasswordMatches:
            focus(.new)
            return false
        case .new:
            values[.confirmation] = nil
            focus(.confirmation)
            return false
        case .confirmation where !newPasswordMatches:
            mismatch = true
            retry(.confirmation)
            return false
        default:
            close()
            return true
        }
    }
}
