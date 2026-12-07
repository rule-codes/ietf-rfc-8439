extension IETF.RFC.`8439` {

    /// The ChaCha20 cipher (sections 2.1 to 2.4): 20 rounds over a 256-bit key, a 32-bit block counter and a
    /// 96-bit nonce.
    public enum ChaCha20 {}
}

extension IETF.RFC.`8439`.ChaCha20 {

    /// The 64 octets of key stream for one block (section 2.3).
    public static func block(key: IETF.RFC.`8439`.Key, counter: UInt32, nonce: IETF.RFC.`8439`.Nonce) -> [UInt8] {
        var state: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]
        state += Self.words(key.bytes)
        state.append(counter)
        state += Self.words(nonce.bytes)
        var working = state
        for _ in 0..<10 {
            Self.quarter(&working, 0, 4, 8, 12)
            Self.quarter(&working, 1, 5, 9, 13)
            Self.quarter(&working, 2, 6, 10, 14)
            Self.quarter(&working, 3, 7, 11, 15)
            Self.quarter(&working, 0, 5, 10, 15)
            Self.quarter(&working, 1, 6, 11, 12)
            Self.quarter(&working, 2, 7, 8, 13)
            Self.quarter(&working, 3, 4, 9, 14)
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(64)
        for index in 0..<16 {
            let word = working[index] &+ state[index]
            bytes.append(UInt8(truncatingIfNeeded: word))
            bytes.append(UInt8(truncatingIfNeeded: word >> 8))
            bytes.append(UInt8(truncatingIfNeeded: word >> 16))
            bytes.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return bytes
    }

    /// `text` with the key stream added to it, starting at block `counter` (section 2.4). The same call turns
    /// plaintext into ciphertext and ciphertext into plaintext.
    public static func applied(to text: [UInt8], key: IETF.RFC.`8439`.Key, counter: UInt32, nonce: IETF.RFC.`8439`.Nonce) -> [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(text.count)
        var block = counter
        var offset = 0
        while offset < text.count {
            let stream = Self.block(key: key, counter: block, nonce: nonce)
            let end = min(offset + 64, text.count)
            for index in offset..<end {
                result.append(text[index] ^ stream[index - offset])
            }
            offset = end
            block &+= 1
        }
        return result
    }

    /// The quarter round on four words of the state (sections 2.1 and 2.2).
    static func quarter(_ state: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        state[a] &+= state[b]
        state[d] = Self.rolled(state[d] ^ state[a], 16)
        state[c] &+= state[d]
        state[b] = Self.rolled(state[b] ^ state[c], 12)
        state[a] &+= state[b]
        state[d] = Self.rolled(state[d] ^ state[a], 8)
        state[c] &+= state[d]
        state[b] = Self.rolled(state[b] ^ state[c], 7)
    }

    static func rolled(_ word: UInt32, _ bits: UInt32) -> UInt32 {
        word << bits | word >> (32 - bits)
    }

    /// `bytes` as little-endian 32-bit words.
    static func words(_ bytes: [UInt8]) -> [UInt32] {
        stride(from: 0, to: bytes.count, by: 4).map { index in
            UInt32(bytes[index]) | UInt32(bytes[index + 1]) << 8 | UInt32(bytes[index + 2]) << 16 | UInt32(bytes[index + 3]) << 24
        }
    }
}
