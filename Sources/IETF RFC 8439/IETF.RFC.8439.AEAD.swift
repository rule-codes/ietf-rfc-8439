extension IETF.RFC.`8439` {
    @frozen public enum AEAD {}
}

extension IETF.RFC.`8439`.AEAD {
    public static func sealed(_ plaintext: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8] = []) -> [UInt8] {
        let ciphertext = IETF.RFC.`8439`.ChaCha20.applied(to: plaintext, key: key, counter: 1, nonce: nonce)
        return ciphertext + Self.tag(of: ciphertext, key: key, nonce: nonce, associated: associated)
    }

    public static func opened(_ sealed: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8] = []) throws(Error) -> [UInt8] {
        let length = IETF.RFC.`8439`.Poly1305.length
        guard sealed.count >= length else { throw .forged }
        let ciphertext = Array(sealed[..<(sealed.count - length)])
        let expected = Self.tag(of: ciphertext, key: key, nonce: nonce, associated: associated)
        var difference: UInt8 = 0
        for index in 0..<length {
            difference |= sealed[ciphertext.count + index] ^ expected[index]
        }
        guard difference == 0 else { throw .forged }
        return IETF.RFC.`8439`.ChaCha20.applied(to: ciphertext, key: key, counter: 1, nonce: nonce)
    }

    public static func oneTimeKey(key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce) -> IETF.RFC.`8439`.Key {
        IETF.RFC.`8439`.Key(half: IETF.RFC.`8439`.ChaCha20.block(key: key, counter: 0, nonce: nonce))
    }

    static func tag(of ciphertext: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8]) -> [UInt8] {
        var data = associated + [UInt8](repeating: 0, count: (16 - associated.count % 16) % 16)
        data += ciphertext + [UInt8](repeating: 0, count: (16 - ciphertext.count % 16) % 16)
        data += Self.length(associated.count) + Self.length(ciphertext.count)
        return IETF.RFC.`8439`.Poly1305.tag(for: data, key: Self.oneTimeKey(key: key, nonce: nonce))
    }

    static func length(_ count: Int) -> [UInt8] {
        (0..<8).map { UInt8(truncatingIfNeeded: UInt64(count) >> (UInt64($0) * 8)) }
    }
}
