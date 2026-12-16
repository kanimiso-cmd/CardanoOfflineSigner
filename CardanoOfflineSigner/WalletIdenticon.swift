import Foundation

struct WalletIdenticon: Equatable {
    static let side = 7

    // Eternl's default palettes, indexed by the first byte of the wallet checksum hash.
    private static let palettes: [[UInt32]] = [
        [0xE1F2FF, 0x17D1AA, 0xA80B32],
        [0xE1F2FF, 0xFA5380, 0x0833B2],
        [0xE1F2FF, 0xF06EF5, 0x0804F7],
        [0xE1F2FF, 0xEBB687, 0x852D62],
        [0xE1F2FF, 0xF59F9A, 0x085F48],
    ]

    let pixels: [UInt32]

    init?(accountXPub: [UInt8]) {
        guard accountXPub.count == 64 else { return nil }
        let hash = Self.checksumHash(accountXPub)
        let palette = Self.palettes[Int(hash[0]) % Self.palettes.count]
        var state = [Int32](repeating: 0, count: 4)
        for (index, byte) in Self.hexBytes(hash).enumerated() {
            let slot = index % state.count
            state[slot] = state[slot] &* 31 &+ Int32(byte)
        }

        // Match Blockies' JavaScript signed shifts, followed by unsigned conversion.
        let halfWidth = (Self.side + 1) / 2
        var pixels: [UInt32] = []
        pixels.reserveCapacity(Self.side * Self.side)
        for _ in 0..<Self.side {
            var row: [UInt32] = []
            for _ in 0..<halfWidth {
                let first = state[0] ^ (state[0] << 11)
                let last = state[3]
                state = [state[1], state[2], last, last ^ (last >> 19) ^ first ^ (first >> 8)]
                let random = Double(UInt32(bitPattern: state[3])) / 2_147_483_648
                row.append(palette[Int(2.3 * random)])
            }
            pixels.append(contentsOf: row)
            pixels.append(contentsOf: row.dropLast().reversed())
        }
        self.pixels = pixels
    }

    private static func hexBytes(_ bytes: [UInt8]) -> [UInt8] {
        let digits = Array("0123456789abcdef".utf8)
        return bytes.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 0x0f)]] }
    }

    // CIP-0004 uses unkeyed BLAKE2b-512 with personalization "wallets checksum".
    // A 64-byte xpub becomes exactly one 128-byte block of lowercase ASCII hex.
    private static func checksumHash(_ accountXPub: [UInt8]) -> [UInt8] {
        let iv: [UInt64] = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ]
        let schedule = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
            [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
            [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
            [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
            [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
            [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
            [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
            [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
            [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        ]
        func words(_ bytes: [UInt8]) -> [UInt64] {
            stride(from: 0, to: bytes.count, by: 8).map { offset in
                (0..<8).reduce(UInt64.zero) { $0 | (UInt64(bytes[offset + $1]) << (8 * $1)) }
            }
        }
        let personalization = words(Array("wallets checksum".utf8))
        var hash = iv
        hash[0] ^= 0x01010040 // Fanout 1, depth 1, no key, 64-byte output.
        hash[6] ^= personalization[0]
        hash[7] ^= personalization[1]
        let message = words(hexBytes(accountXPub))
        var v = hash + iv
        v[12] ^= 128
        v[14] = ~v[14] // Final block.
        func rotateRight(_ word: UInt64, _ count: Int) -> UInt64 {
            (word >> count) | (word << (64 - count))
        }
        func mix(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotateRight(v[d] ^ v[a], 32)
            v[c] = v[c] &+ v[d]
            v[b] = rotateRight(v[b] ^ v[c], 24)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotateRight(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotateRight(v[b] ^ v[c], 63)
        }
        for round in 0..<12 {
            let s = schedule[round % schedule.count]
            mix(0, 4, 8, 12, message[s[0]], message[s[1]])
            mix(1, 5, 9, 13, message[s[2]], message[s[3]])
            mix(2, 6, 10, 14, message[s[4]], message[s[5]])
            mix(3, 7, 11, 15, message[s[6]], message[s[7]])
            mix(0, 5, 10, 15, message[s[8]], message[s[9]])
            mix(1, 6, 11, 12, message[s[10]], message[s[11]])
            mix(2, 7, 8, 13, message[s[12]], message[s[13]])
            mix(3, 4, 9, 14, message[s[14]], message[s[15]])
        }
        return (0..<8).flatMap { index in
            let word = hash[index] ^ v[index] ^ v[index + 8]
            return (0..<8).map { UInt8(truncatingIfNeeded: word >> (8 * $0)) }
        }
    }
}
