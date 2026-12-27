internal import CPU

extension IETF.RFC.`8439` {
    public enum AEAD {}
}

extension IETF.RFC.`8439`.AEAD {
    public static func sealed(_ plaintext: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8] = []) -> [UInt8] {
        CPU.Secret.mark(key.bytes.span.bytes)
        var sealed: [UInt8] = []
        sealed.reserveCapacity(plaintext.count &+ IETF.RFC.`8439`.Poly1305.length)
        IETF.RFC.`8439`.ChaCha20.apply(ArraySlice(plaintext), into: &sealed, key: key, counter: 1, nonce: nonce)
        CPU.Secret.release(sealed.span.bytes)
        let tag = Self.tag(of: ArraySlice(sealed), key: key, nonce: nonce, associated: associated)
        CPU.Secret.release(tag.span.bytes)
        for index in tag.indices { sealed.append(tag[index]) }
        return sealed
    }

    public static func opened(_ sealed: [UInt8], key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce, associated: [UInt8] = []) throws(Error) -> [UInt8] {
        CPU.Secret.mark(key.bytes.span.bytes)
        let ciphertext = sealed.dropLast(IETF.RFC.`8439`.Poly1305.length)
        var received = sealed.suffix(IETF.RFC.`8439`.Poly1305.length).makeIterator()
        let expected = Self.tag(of: ciphertext, key: key, nonce: nonce, associated: associated)
        CPU.Secret.mark(expected.span.bytes)
        var difference: UInt8 = 0
        for index in expected.indices {
            guard let octet = received.next() else { throw .forged }
            difference |= octet ^ expected[index]
        }
        guard CPU.Secret.release(difference) == 0 else { throw .forged }
        var plaintext: [UInt8] = []
        plaintext.reserveCapacity(ciphertext.count)
        IETF.RFC.`8439`.ChaCha20.apply(ciphertext, into: &plaintext, key: key, counter: 1, nonce: nonce)
        return plaintext
    }

    public static func oneTimeKey(key: IETF.RFC.`8439`.Key, nonce: IETF.RFC.`8439`.Nonce) -> IETF.RFC.`8439`.Key {
        CPU.Secret.mark(key.bytes.span.bytes)
        return IETF.RFC.`8439`.Key(half: IETF.RFC.`8439`.ChaCha20.stream(key: key, counter: 0, nonce: nonce))
    }

    static func tag(
        of ciphertext: ArraySlice<UInt8>,
        key: IETF.RFC.`8439`.Key,
        nonce: IETF.RFC.`8439`.Nonce,
        associated: [UInt8]
    ) -> Swift.InlineArray<16, UInt8> {
        let stream = IETF.RFC.`8439`.ChaCha20.stream(key: key, counter: 0, nonce: nonce)
        CPU.Secret.mark(stream.span.bytes)
        var mac = IETF.RFC.`8439`.Poly1305.Accumulator(stream.span.bytes)
        mac.absorb(ArraySlice(associated), padded: true)
        mac.absorb(ciphertext, padded: true)
        var lengths = Swift.InlineArray<17, UInt8>(repeating: 0)
        for index in 0..<8 {
            lengths[index] = UInt8(truncatingIfNeeded: UInt64(associated.count) >> (UInt64(index) * 8))
            lengths[8 + index] = UInt8(truncatingIfNeeded: UInt64(ciphertext.count) >> (UInt64(index) * 8))
        }
        lengths[16] = 1
        mac.absorb(lengths)
        return mac.tag
    }
}
