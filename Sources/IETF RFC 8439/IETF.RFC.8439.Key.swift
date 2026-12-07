extension IETF.RFC.`8439` {

    /// A 256-bit key (section 2.3): 32 octets with no structure. It is the cipher's key, and a Poly1305 one-time
    /// key is one too (section 2.5).
    public struct Key: Sendable, Hashable {

        public let bytes: [UInt8]

        /// The key that `bytes` spell, or nil when they are not exactly 32.
        public init?(_ bytes: [UInt8]) {
            guard bytes.count == Self.length else { return nil }
            self.bytes = bytes
        }

        /// The first 32 octets of one 64-octet key stream block.
        init(half block: [UInt8]) {
            self.bytes = Array(block.prefix(Self.length))
        }
    }
}

extension IETF.RFC.`8439`.Key {

    /// The number of octets in a key.
    public static let length = 32
}
