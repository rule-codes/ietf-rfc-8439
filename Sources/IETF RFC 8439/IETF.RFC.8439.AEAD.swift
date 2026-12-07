extension IETF.RFC.`8439` {

    /// AEAD_CHACHA20_POLY1305 (section 2.8): ChaCha20 encrypts, and Poly1305 authenticates the ciphertext
    /// together with data that is sent in the clear.
    public enum AEAD {}
}

extension IETF.RFC.`8439`.AEAD {

    /// `plaintext` encrypted under `key` and `nonce`, followed by the 16-octet tag over `associated` and the
    /// ciphertext. A nonce is used for one message only under one key.
    public static func sealed(_ plaintext: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8] = []) -> [UInt8] {
        let ciphertext = IETF.RFC.`8439`.ChaCha20.applied(to: plaintext, key: key, counter: 1, nonce: nonce)
        return ciphertext + Self.tag(of: ciphertext, key: key, nonce: nonce, associated: associated)
    }

    /// The plaintext of `sealed`, a ciphertext followed by its tag, or ``Error/forged`` when the tag is not the
    /// one `key`, `nonce` and `associated` give. Nothing is decrypted before the tag is checked.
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

    /// The one-time Poly1305 key for `nonce` (section 2.6): the first half of key stream block 0.
    public static func oneTimeKey(key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce) -> IETF.RFC.`8439`.Key {
        // 32 octets of a 64-octet block always make a key.
        IETF.RFC.`8439`.Key(Array(IETF.RFC.`8439`.ChaCha20.block(key: key, counter: 0, nonce: nonce).prefix(32)))!
    }

    static func tag(of ciphertext: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8]) -> [UInt8] {
        var data = associated + [UInt8](repeating: 0, count: (16 - associated.count % 16) % 16)
        data += ciphertext + [UInt8](repeating: 0, count: (16 - ciphertext.count % 16) % 16)
        data += Self.length(associated.count) + Self.length(ciphertext.count)
        return IETF.RFC.`8439`.Poly1305.tag(for: data, key: Self.oneTimeKey(key: key, nonce: nonce))
    }

    /// A length as 8 little-endian octets.
    static func length(_ count: Int) -> [UInt8] {
        (0..<8).map { UInt8(truncatingIfNeeded: UInt64(count) >> (UInt64($0) * 8)) }
    }
}
