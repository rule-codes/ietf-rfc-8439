extension IETF.RFC.`8439` {
    @frozen public struct Key: Sendable, Hashable {
        public let bytes: [UInt8]

        public init?(_ bytes: [UInt8]) {
            guard bytes.count == Self.length else { return nil }
            self.bytes = bytes
        }

        init(half block: [UInt8]) {
            self.bytes = Array(block.prefix(Self.length))
        }
    }
}

extension IETF.RFC.`8439`.Key {
    public static let length = 32
}
