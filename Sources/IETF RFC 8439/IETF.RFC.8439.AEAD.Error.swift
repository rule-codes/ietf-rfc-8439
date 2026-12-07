extension IETF.RFC.`8439`.AEAD {

    public enum Error: Swift.Error, Sendable, Equatable {
        /// The tag does not belong to the ciphertext, the associated data, the key and the nonce.
        case forged
    }
}
