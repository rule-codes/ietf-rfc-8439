extension IETF.RFC.`8439` {
    @frozen public enum Poly1305 {}
}

extension IETF.RFC.`8439`.Poly1305 {
    public static let length = 16

    public static func tag(for message: [UInt8], key: IETF.RFC.`8439`.Key) -> [UInt8] {
        var raw = Swift.InlineArray<32, UInt8>(repeating: 0)
        for index in 0..<32 { raw[index] = key.bytes[index] }
        var mac = Accumulator(raw)
        var offset = 0
        while offset < message.count {
            let count = min(16, message.count - offset)
            var block = Swift.InlineArray<17, UInt8>(repeating: 0)
            for index in 0..<count { block[index] = message[offset + index] }
            block[count] = 1
            offset += count
            mac.absorb(block)
        }
        let tag = mac.tag
        var bytes: [UInt8] = []
        bytes.reserveCapacity(Self.length)
        for index in 0..<Self.length { bytes.append(tag[index]) }
        return bytes
    }
}
