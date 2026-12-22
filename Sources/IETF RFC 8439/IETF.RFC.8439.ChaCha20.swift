extension IETF.RFC.`8439` {
    @frozen public enum ChaCha20 {}
}

extension IETF.RFC.`8439`.ChaCha20 {
    public static func block(key: IETF.RFC.`8439`.Key, counter: UInt32, nonce: IETF.RFC.`8439`.Nonce) -> [UInt8] {
        let stream = Self.stream(key: key, counter: counter, nonce: nonce)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(64)
        for index in 0..<64 { bytes.append(stream[index]) }
        return bytes
    }

    public static func applied(to text: [UInt8], key: IETF.RFC.`8439`.Key, counter: UInt32, nonce: IETF.RFC.`8439`.Nonce) -> [UInt8] {
        var result: [UInt8] = []
        result.reserveCapacity(text.count)
        Self.apply(ArraySlice(text), into: &result, key: key, counter: counter, nonce: nonce)
        return result
    }

    static func apply(
        _ text: ArraySlice<UInt8>,
        into result: inout [UInt8],
        key: IETF.RFC.`8439`.Key,
        counter: UInt32,
        nonce: IETF.RFC.`8439`.Nonce
    ) {
        var block = counter
        var offset = text.startIndex
        while offset < text.endIndex {
            let stream = Self.stream(key: key, counter: block, nonce: nonce)
            let end = min(offset + 64, text.endIndex)
            for index in offset..<end {
                result.append(text[index] ^ stream[index - offset])
            }
            offset = end
            block &+= 1
        }
    }

    static func stream(key: IETF.RFC.`8439`.Key, counter: UInt32, nonce: IETF.RFC.`8439`.Nonce) -> Swift.InlineArray<64, UInt8> {
        var state = Swift.InlineArray<16, UInt32>(repeating: 0)
        state[0] = 0x6170_7865
        state[1] = 0x3320_646e
        state[2] = 0x7962_2d32
        state[3] = 0x6b20_6574
        for index in 0..<8 { state[4 + index] = Self.word(key.bytes, index * 4) }
        state[12] = counter
        for index in 0..<3 { state[13 + index] = Self.word(nonce.bytes, index * 4) }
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
        var bytes = Swift.InlineArray<64, UInt8>(repeating: 0)
        for index in 0..<16 {
            let word = working[index] &+ state[index]
            bytes[index * 4] = UInt8(truncatingIfNeeded: word)
            bytes[index * 4 + 1] = UInt8(truncatingIfNeeded: word >> 8)
            bytes[index * 4 + 2] = UInt8(truncatingIfNeeded: word >> 16)
            bytes[index * 4 + 3] = UInt8(truncatingIfNeeded: word >> 24)
        }
        return bytes
    }

    static func quarter(_ state: inout Swift.InlineArray<16, UInt32>, _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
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

    static func word(_ bytes: [UInt8], _ index: Int) -> UInt32 {
        UInt32(bytes[index]) | UInt32(bytes[index + 1]) << 8 | UInt32(bytes[index + 2]) << 16 | UInt32(bytes[index + 3]) << 24
    }
}
