extension IETF.RFC.`8439` {

    /// The Poly1305 one-time authenticator (section 2.5): a 16-octet tag of a message under a 32-octet key that is
    /// used for one message only.
    public enum Poly1305 {}
}

extension IETF.RFC.`8439`.Poly1305 {

    /// The number of octets in a tag.
    public static let length = 16

    /// The tag of `message` under the one-time `key`: the message as a polynomial in `r` modulo 2^130 - 5, plus
    /// `s`, where `r` is the clamped first half of the key and `s` its second half.
    public static func tag(for message: [UInt8], key: IETF.RFC.`8439`.Key) -> [UInt8] {
        // WHY: the accumulator and `r` are held as five 26-bit limbs, so that every product fits in 64 bits.
        let k = key.bytes
        let mask: UInt64 = 0x3ff_ffff
        let r0 = Self.word(k, 0) & 0x3ff_ffff
        let r1 = (Self.word(k, 3) >> 2) & 0x3ff_ff03
        let r2 = (Self.word(k, 6) >> 4) & 0x3ff_c0ff
        let r3 = (Self.word(k, 9) >> 6) & 0x3f0_3fff
        let r4 = (Self.word(k, 12) >> 8) & 0x00f_ffff
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5)
        var (h0, h1, h2, h3, h4): (UInt64, UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0, 0)

        var offset = 0
        while offset < message.count {
            let count = min(16, message.count - offset)
            var block = [UInt8](repeating: 0, count: 17)
            for index in 0..<count { block[index] = message[offset + index] }
            block[count] = 1
            offset += count

            h0 += Self.word(block, 0) & mask
            h1 += (Self.word(block, 3) >> 2) & mask
            h2 += (Self.word(block, 6) >> 4) & mask
            h3 += (Self.word(block, 9) >> 6) & mask
            h4 += (Self.word(block, 12) >> 8) | (UInt64(block[16]) << 24)

            let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
            var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
            var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
            var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
            var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

            var carry = d0 >> 26
            h0 = d0 & mask
            d1 += carry
            carry = d1 >> 26
            h1 = d1 & mask
            d2 += carry
            carry = d2 >> 26
            h2 = d2 & mask
            d3 += carry
            carry = d3 >> 26
            h3 = d3 & mask
            d4 += carry
            carry = d4 >> 26
            h4 = d4 & mask
            h0 += carry * 5
            carry = h0 >> 26
            h0 &= mask
            h1 += carry
        }

        // WHY: carry fully, then subtract 2^130 - 5 once when the accumulator is at least that.
        var carry = h1 >> 26
        h1 &= mask
        h2 += carry
        carry = h2 >> 26
        h2 &= mask
        h3 += carry
        carry = h3 >> 26
        h3 &= mask
        h4 += carry
        carry = h4 >> 26
        h4 &= mask
        h0 += carry * 5
        carry = h0 >> 26
        h0 &= mask
        h1 += carry

        var g0 = h0 + 5
        carry = g0 >> 26
        g0 &= mask
        var g1 = h1 + carry
        carry = g1 >> 26
        g1 &= mask
        var g2 = h2 + carry
        carry = g2 >> 26
        g2 &= mask
        var g3 = h3 + carry
        carry = g3 >> 26
        g3 &= mask
        let g4 = h4 + carry
        // WHY: `reduced` is all ones when h + 5 reached 2^130, which is when h is at least 2^130 - 5.
        let reduced: UInt64 = 0 &- (g4 >> 26)
        let kept = ~reduced
        h0 = (h0 & kept) | (g0 & reduced)
        h1 = (h1 & kept) | (g1 & reduced)
        h2 = (h2 & kept) | (g2 & reduced)
        h3 = (h3 & kept) | (g3 & reduced)
        h4 = (h4 & kept) | (g4 & mask & reduced)

        // WHY: the tag is the low 128 bits as four 32-bit words, plus `s`.
        let w0 = (h0 | h1 << 26) & 0xffff_ffff
        let w1 = (h1 >> 6 | h2 << 20) & 0xffff_ffff
        let w2 = (h2 >> 12 | h3 << 14) & 0xffff_ffff
        let w3 = (h3 >> 18 | h4 << 8) & 0xffff_ffff
        var tag: [UInt8] = []
        tag.reserveCapacity(Self.length)
        var sum: UInt64 = 0
        for (index, word) in [w0, w1, w2, w3].enumerated() {
            sum = word + Self.word(k, 16 + index * 4) + (sum >> 32)
            tag.append(UInt8(truncatingIfNeeded: sum))
            tag.append(UInt8(truncatingIfNeeded: sum >> 8))
            tag.append(UInt8(truncatingIfNeeded: sum >> 16))
            tag.append(UInt8(truncatingIfNeeded: sum >> 24))
        }
        return tag
    }

    /// The little-endian 32-bit word at `offset` in `bytes`.
    static func word(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        UInt64(bytes[offset]) | UInt64(bytes[offset + 1]) << 8 | UInt64(bytes[offset + 2]) << 16 | UInt64(bytes[offset + 3]) << 24
    }
}
