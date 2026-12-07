extension IETF.RFC.`8439` {

    /// A 96-bit nonce (section 2.3): 12 octets that must never repeat under one key.
    public struct Nonce: Sendable, Hashable {

        public let bytes: [UInt8]

        /// The nonce that `bytes` spell, or nil when they are not exactly 12.
        public init?(_ bytes: [UInt8]) {
            guard bytes.count == Self.length else { return nil }
            self.bytes = bytes
        }
    }
}

extension IETF.RFC.`8439`.Nonce {

    /// The number of octets in a nonce.
    public static let length = 12
}
