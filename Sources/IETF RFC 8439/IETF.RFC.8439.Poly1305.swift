internal import CPU

extension IETF.RFC.`8439` {
    public enum Poly1305 {}
}

extension IETF.RFC.`8439`.Poly1305 {
    public static var length: Int { 16 }

    public static func tag(for message: [UInt8], key: IETF.RFC.`8439`.Key) -> [UInt8] {
        CPU.Secret.mark(key.bytes.span.bytes)
        var mac = Accumulator(key.bytes.span.bytes)
        mac.absorb(ArraySlice(message), padded: false)
        let tag = mac.tag
        CPU.Secret.release(tag.span.bytes)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(Self.length)
        for index in tag.indices { bytes.append(tag[index]) }
        return bytes
    }
}
