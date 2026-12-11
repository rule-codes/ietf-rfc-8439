extension IETF.RFC.`8439` {
    @frozen public struct Nonce: Sendable, Hashable {
        public let bytes: [UInt8]

        public init?(_ bytes: [UInt8]) {
            guard bytes.count == Self.length else { return nil }
            self.bytes = bytes
        }
    }
}

extension IETF.RFC.`8439`.Nonce {
    public static let length = 12
}
