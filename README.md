# ietf-rfc-8439

Use this package to encrypt a text so that only the holder of a key can read it, and so that any change to it is noticed: AEAD_CHACHA20_POLY1305 of RFC 8439. Make a `IETF.RFC.`8439`.Key` from 32 octets and a `IETF.RFC.`8439`.Nonce` from 12, call `IETF.RFC.`8439`.AEAD.sealed(_:key:nonce:associated:)`, keep the nonce beside the result, and read it back with `opened(_:key:nonce:associated:)`. `ChaCha20` and `Poly1305` are the two parts on their own.

## Laws

- The block function, Poly1305 and the AEAD match the test vectors of RFC 8439, sections 2.3.2, 2.5.2 and 2.8.2, and Poly1305 matches test vectors 4 to 11 of appendix A.3.
- A sealed text is the ciphertext followed by its 16-octet tag, so it is 16 octets longer than the plaintext.
- `opened` throws `forged` when the key, the nonce, the associated data or any octet differs. It checks the tag before it decrypts, and the comparison does not stop at the first difference.
- A nonce is used for one message only under one key. The package takes the nonce as an input and draws no randomness of its own.
- A key is exactly 32 octets and a nonce exactly 12; other lengths give nil.
