internal import CPU

extension IETF.RFC.`8439` {
    @frozen public struct Key: Hashable {
        public let bytes: [UInt8]

        public init?(_ bytes: [UInt8]) {
            guard bytes.count == Self.length else { return nil }
            CPU.Secret.mark(bytes.span.bytes)
            self.bytes = bytes
        }

        init(half stream: Swift.InlineArray<64, UInt8>) {
            var stream = stream
            CPU.Secret.mark(&stream)
            var bytes: [UInt8] = []
            bytes.reserveCapacity(Self.length)
            for index in 0..<Self.length { bytes.append(stream[index]) }
            self.bytes = bytes
        }
    }
}

extension IETF.RFC.`8439`.Key {
    public static var length: Int { 32 }
}
