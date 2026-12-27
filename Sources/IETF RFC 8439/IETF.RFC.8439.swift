public import IETF_RFC

extension IETF.RFC {
    public enum `8439` {}
}

extension IETF.RFC.`8439` {
    static func word(_ bytes: RawSpan, at offset: Int) -> UInt32 {
        bytes.load(fromByteOffset: offset, as: UInt32.self, .littleEndian)
    }
}
