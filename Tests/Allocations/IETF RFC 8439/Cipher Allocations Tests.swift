#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_8439
    import Testing

    extension Allocations {
        static let cipherKey = IETF.RFC.`8439`.Key(Swift.Array(0x80...0x9f))
        static let cipherNonce = IETF.RFC.`8439`.Nonce([7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47])

        @Test
        func `ChaCha20.block(key:counter:nonce:) returns one block`() throws {
            let (key, nonce) = (try #require(Self.cipherKey), try #require(Self.cipherNonce))
            Self.record("IETF.RFC.`8439`.ChaCha20.block(key:counter:nonce:)", expected: 1) {
                Benchmark.consume(IETF.RFC.`8439`.ChaCha20.block(key: key, counter: 1, nonce: nonce))
            }
        }

        @Test
        func `ChaCha20.applied(to:key:counter:nonce:) returns the text`() throws {
            let (key, nonce) = (try #require(Self.cipherKey), try #require(Self.cipherNonce))
            let text = [UInt8](repeating: 0x2a, count: 200)
            Self.record("IETF.RFC.`8439`.ChaCha20.applied(to:key:counter:nonce:)", expected: 1) {
                do {
                    Benchmark.consume(try IETF.RFC.`8439`.ChaCha20.applied(to: text, key: key, counter: 1, nonce: nonce))
                } catch {}
            }
        }

        @Test
        func `Poly1305.tag(for:key:) returns the tag`() throws {
            let key = try #require(Self.cipherKey)
            let message = [UInt8](repeating: 0x2a, count: 200)
            Self.record("IETF.RFC.`8439`.Poly1305.tag(for:key:)", expected: 1) {
                Benchmark.consume(IETF.RFC.`8439`.Poly1305.tag(for: message, key: key))
            }
        }

        @Test
        func `AEAD.oneTimeKey(key:nonce:) returns the key`() throws {
            let (key, nonce) = (try #require(Self.cipherKey), try #require(Self.cipherNonce))
            Self.record("IETF.RFC.`8439`.AEAD.oneTimeKey(key:nonce:)", expected: 1) {
                Benchmark.consume(IETF.RFC.`8439`.AEAD.oneTimeKey(key: key, nonce: nonce))
            }
        }

        @Test
        func `AEAD.sealed(_:key:nonce:associated:) returns the sealed text`() throws {
            let (key, nonce) = (try #require(Self.cipherKey), try #require(Self.cipherNonce))
            let text = [UInt8](repeating: 0x2a, count: 200)
            let associated: [UInt8] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2]
            Self.record("IETF.RFC.`8439`.AEAD.sealed(_:key:nonce:associated:)", expected: 1) {
                Benchmark.consume(IETF.RFC.`8439`.AEAD.sealed(text, key: key, nonce: nonce, associated: associated))
            }
        }

        @Test
        func `AEAD.opened(_:key:nonce:associated:) returns the text`() throws {
            let (key, nonce) = (try #require(Self.cipherKey), try #require(Self.cipherNonce))
            let associated: [UInt8] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2]
            let sealed = IETF.RFC.`8439`.AEAD.sealed(
                [UInt8](repeating: 0x2a, count: 200),
                key: key,
                nonce: nonce,
                associated: associated
            )
            Self.record("IETF.RFC.`8439`.AEAD.opened(_:key:nonce:associated:)", expected: 1) {
                do {
                    Benchmark.consume(try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: associated))
                } catch {}
            }
        }
    }
#endif
