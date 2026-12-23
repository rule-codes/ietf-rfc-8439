extension IETF.RFC.`8439`.Poly1305 {
    struct Accumulator {
        let r0: UInt64
        let r1: UInt64
        let r2: UInt64
        let r3: UInt64
        let r4: UInt64
        let s: Swift.InlineArray<4, UInt64>
        var h0: UInt64 = 0
        var h1: UInt64 = 0
        var h2: UInt64 = 0
        var h3: UInt64 = 0
        var h4: UInt64 = 0

        init(_ key: Swift.InlineArray<32, UInt8>) {
            r0 = UInt64(key.span.bytes.load(fromByteOffset: 0, as: UInt32.self, .littleEndian)) & 0x3ff_ffff
            r1 = (UInt64(key.span.bytes.load(fromByteOffset: 3, as: UInt32.self, .littleEndian)) >> 2) & 0x3ff_ff03
            r2 = (UInt64(key.span.bytes.load(fromByteOffset: 6, as: UInt32.self, .littleEndian)) >> 4) & 0x3ff_c0ff
            r3 = (UInt64(key.span.bytes.load(fromByteOffset: 9, as: UInt32.self, .littleEndian)) >> 6) & 0x3f0_3fff
            r4 = (UInt64(key.span.bytes.load(fromByteOffset: 12, as: UInt32.self, .littleEndian)) >> 8) & 0x00f_ffff
            var s = Swift.InlineArray<4, UInt64>(repeating: 0)
            for index in 0..<4 { s[index] = UInt64(key.span.bytes.load(fromByteOffset: 16 + index * 4, as: UInt32.self, .littleEndian)) }
            self.s = s
        }

        init(_ stream: Swift.InlineArray<64, UInt8>) {
            var key = Swift.InlineArray<32, UInt8>(repeating: 0)
            for index in 0..<32 { key[index] = stream[index] }
            self.init(key)
        }
    }
}

extension IETF.RFC.`8439`.Poly1305.Accumulator {
    static let mask: UInt64 = 0x3ff_ffff

    mutating func absorb(padded bytes: ArraySlice<UInt8>) {
        var offset = bytes.startIndex
        while offset < bytes.endIndex {
            let end = min(offset + 16, bytes.endIndex)
            var block = Swift.InlineArray<17, UInt8>(repeating: 0)
            for index in offset..<end { block[index - offset] = bytes[index] }
            block[16] = 1
            offset = end
            absorb(block)
        }
    }

    mutating func absorb(_ block: Swift.InlineArray<17, UInt8>) {
        let mask = Self.mask
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5)
        h0 += UInt64(block.span.bytes.load(fromByteOffset: 0, as: UInt32.self, .littleEndian)) & mask
        h1 += (UInt64(block.span.bytes.load(fromByteOffset: 3, as: UInt32.self, .littleEndian)) >> 2) & mask
        h2 += (UInt64(block.span.bytes.load(fromByteOffset: 6, as: UInt32.self, .littleEndian)) >> 4) & mask
        h3 += (UInt64(block.span.bytes.load(fromByteOffset: 9, as: UInt32.self, .littleEndian)) >> 6) & mask
        h4 += (UInt64(block.span.bytes.load(fromByteOffset: 12, as: UInt32.self, .littleEndian)) >> 8) | (UInt64(block[16]) << 24)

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

    var tag: Swift.InlineArray<16, UInt8> {
        let mask = Self.mask
        var (h0, h1, h2, h3, h4) = (h0, h1, h2, h3, h4)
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
        let reduced: UInt64 = 0 &- (g4 >> 26)
        let kept = ~reduced
        h0 = (h0 & kept) | (g0 & reduced)
        h1 = (h1 & kept) | (g1 & reduced)
        h2 = (h2 & kept) | (g2 & reduced)
        h3 = (h3 & kept) | (g3 & reduced)
        h4 = (h4 & kept) | (g4 & mask & reduced)

        var words = Swift.InlineArray<4, UInt64>(repeating: 0)
        words[0] = (h0 | h1 << 26) & 0xffff_ffff
        words[1] = (h1 >> 6 | h2 << 20) & 0xffff_ffff
        words[2] = (h2 >> 12 | h3 << 14) & 0xffff_ffff
        words[3] = (h3 >> 18 | h4 << 8) & 0xffff_ffff
        var tag = Swift.InlineArray<16, UInt8>(repeating: 0)
        var sum: UInt64 = 0
        for index in 0..<4 {
            sum = words[index] + s[index] + (sum >> 32)
            tag[index * 4] = UInt8(truncatingIfNeeded: sum)
            tag[index * 4 + 1] = UInt8(truncatingIfNeeded: sum >> 8)
            tag[index * 4 + 2] = UInt8(truncatingIfNeeded: sum >> 16)
            tag[index * 4 + 3] = UInt8(truncatingIfNeeded: sum >> 24)
        }
        return tag
    }
}
