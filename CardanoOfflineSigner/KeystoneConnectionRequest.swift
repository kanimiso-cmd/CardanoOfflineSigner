import URKit

struct KeystoneConnectionRequest {
    typealias Path = CardanoAccountXPubProvider.Path

    enum Failure: Error {
        case unsupported
        case wrongKey

        var message: String {
            switch self {
            case .unsupported: appText("このQRは対応するCardanoウォレットの接続要求ではありません。", "This QR code is not a supported Cardano connection request.")
            case .wrongKey: appText("接続要求が指定する鍵と、選択した鍵が一致しません。", "The requested key does not match the selected key.")
            }
        }
    }

    let paths: [Path]
    let fingerprint: UInt32?

    init(ur: UR) throws {
        guard ur.type == "qr-hardware-call", case let .map(root) = ur.cbor,
              root.get(1) == .unsigned(0),
              root.get(4).map({ $0 == .unsigned(0) || $0 == .unsigned(1) }) ?? true,
              case let .tagged(1301, .map(parameters))? = root.get(2),
              case let .array(schemas)? = parameters.get(1),
              (1...64).contains(schemas.count) else { throw Failure.unsupported }

        var paths: [Path] = []
        var seen: Set<Path> = []
        var fingerprint: UInt32?
        for item in schemas {
            guard case let .tagged(1302, .map(schema)) = item,
                  schema.get(2) == .unsigned(1), schema.get(3) == .unsigned(1),
                  case let .tagged(304, .map(keypath))? = schema.get(1),
                  case let .array(components)? = keypath.get(1), components.count == 6,
                  case let .unsigned(purpose) = components[0], components[1] == .true,
                  components[2] == .unsigned(1815), components[3] == .true,
                  case let .unsigned(account) = components[4], components[5] == .true,
                  (purpose == 1852 && account <= 23) || (purpose == 1854 && account == 0),
                  schema.get(4).map({
                      $0 == .text("ADA") || (purpose == 1854 && $0 == .text("ADA_CIP_1854"))
                  }) ?? true,
                  keypath.get(3).map({ $0 == .unsigned(3) }) ?? true else { throw Failure.unsupported }

            if let source = keypath.get(2) {
                guard case let .unsigned(value) = source, let parsed = UInt32(exactly: value),
                      fingerprint.map({ $0 == parsed }) ?? true else { throw Failure.unsupported }
                fingerprint = parsed
            }
            let path = Path(purpose: UInt32(purpose), accountIndex: UInt32(account))
            if seen.insert(path).inserted { paths.append(path) }
        }
        self.paths = paths
        self.fingerprint = fingerprint
    }
}
