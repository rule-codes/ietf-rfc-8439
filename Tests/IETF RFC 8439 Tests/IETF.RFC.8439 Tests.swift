import IETF_RFC_8439
import Testing

enum `IETF.RFC.8439 Tests` {}

extension `IETF.RFC.8439 Tests` {
    @Suite struct Test {
        @Suite struct Unit {}
    }
}

extension `IETF.RFC.8439 Tests`.Test.Unit {

    @Test
    func `section 2.3.2: the block function's test vector`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(0...31)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(hex("000000090000004a00000000")))
        #expect(
            IETF.RFC.`8439`.ChaCha20.block(key: key, counter: 1, nonce: nonce)
                == hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
        )
    }

    @Test
    func `section 2.4.2: the encryption test vector, and the same operation decrypts it`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(0...31)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(hex("000000000000004a00000000")))
        let plaintext = Array("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let ciphertext = try IETF.RFC.`8439`.ChaCha20.applied(to: plaintext, key: key, counter: 1, nonce: nonce)
        #expect(
            ciphertext
                == hex(
                    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                        + "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
                )
        )
        #expect(try IETF.RFC.`8439`.ChaCha20.applied(to: ciphertext, key: key, counter: 1, nonce: nonce) == plaintext)
    }

    @Test
    func `section 2.5.2: the Poly1305 test vector`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")))
        #expect(IETF.RFC.`8439`.Poly1305.tag(for: Array("Cryptographic Forum Research Group".utf8), key: key) == hex("a8061dc1305136c6c22b8baf0c0127a9"))
    }

    @Test
    func `appendix A.3: Poly1305 test vectors 4 to 11, the edges of the reduction`() throws {
        func tag(_ r: String, _ s: String, _ data: String) throws -> [UInt8] {
            IETF.RFC.`8439`.Poly1305.tag(for: hex(data), key: try #require(IETF.RFC.`8439`.Key(hex(r + s))))
        }
        let zero = "00000000000000000000000000000000"
        let ones = "ffffffffffffffffffffffffffffffff"
        #expect(
            IETF.RFC.`8439`.Poly1305.tag(
                for: Array("'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\nAll mimsy were the borogoves,\nAnd the mome raths outgrabe.".utf8),
                key: try #require(IETF.RFC.`8439`.Key(hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")))
            ) == hex("4541669a7eaaee61e708dc7cbcc5eb62")
        )
        #expect(try tag("02000000000000000000000000000000", zero, ones) == hex("03000000000000000000000000000000"))
        #expect(try tag("02000000000000000000000000000000", ones, "02000000000000000000000000000000") == hex("03000000000000000000000000000000"))
        #expect(try tag("01000000000000000000000000000000", zero, ones + "f0ffffffffffffffffffffffffffffff" + "11000000000000000000000000000000") == hex("05000000000000000000000000000000"))
        #expect(try tag("01000000000000000000000000000000", zero, ones + "fbfefefefefefefefefefefefefefefe" + "01010101010101010101010101010101") == hex(zero))
        #expect(try tag("02000000000000000000000000000000", zero, "fdffffffffffffffffffffffffffffff") == hex("faffffffffffffffffffffffffffffff"))
        let r = "01000000000000000400000000000000"
        let data = "e33594d7505e43b90000000000000000" + "3394d7505e4379cd0100000000000000" + zero
        #expect(try tag(r, zero, data + "01000000000000000000000000000000") == hex("14000000000000005500000000000000"))
        #expect(try tag(r, zero, data) == hex("13000000000000000000000000000000"))
    }

    @Test
    func `section 2.8.2: the AEAD test vector, sealed and opened`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(0x80...0x9f)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(hex("070000004041424344454647")))
        let associated = hex("50515253c0c1c2c3c4c5c6c7")
        let plaintext = Array("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let sealed = IETF.RFC.`8439`.AEAD.sealed(plaintext, key: key, nonce: nonce, associated: associated)
        #expect(
            sealed
                == hex(
                    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                        + "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
                        + "1ae10b594f09e26a7e902ecbd0600691"
                )
        )
        #expect(IETF.RFC.`8439`.AEAD.oneTimeKey(key: key, nonce: nonce).bytes == hex("7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff"))
        #expect(try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: associated) == plaintext)
    }

    @Test
    func `a sealed text opens only with its own key, nonce, associated data and every octet as it was`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(1...32)))
        let other = try #require(IETF.RFC.`8439`.Key(Array(2...33)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(Array(1...12)))
        let later = try #require(IETF.RFC.`8439`.Nonce(Array(2...13)))
        let sealed = IETF.RFC.`8439`.AEAD.sealed(Array("a secret".utf8), key: key, nonce: nonce, associated: [1])
        #expect(try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: [1]) == Array("a secret".utf8))
        #expect(throws: IETF.RFC.`8439`.AEAD.Error.forged) { try IETF.RFC.`8439`.AEAD.opened(sealed, key: other, nonce: nonce, associated: [1]) }
        #expect(throws: IETF.RFC.`8439`.AEAD.Error.forged) { try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: later, associated: [1]) }
        #expect(throws: IETF.RFC.`8439`.AEAD.Error.forged) { try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: [2]) }
        #expect(throws: IETF.RFC.`8439`.AEAD.Error.forged) { try IETF.RFC.`8439`.AEAD.opened(Array(sealed.prefix(15)), key: key, nonce: nonce, associated: [1]) }
        for index in sealed.indices {
            var altered = sealed
            altered[index] ^= 0x01
            #expect(throws: IETF.RFC.`8439`.AEAD.Error.forged) { try IETF.RFC.`8439`.AEAD.opened(altered, key: key, nonce: nonce, associated: [1]) }
        }
    }

    @Test
    func `an empty text seals to its tag alone, and a key or nonce of another length is refused`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(1...32)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(Array(1...12)))
        let sealed = IETF.RFC.`8439`.AEAD.sealed([], key: key, nonce: nonce)
        #expect(sealed.count == 16)
        #expect(try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce) == [])
        #expect(IETF.RFC.`8439`.Key(Array(1...31)) == nil)
        #expect(IETF.RFC.`8439`.Nonce(Array(1...13)) == nil)
    }
}

extension `IETF.RFC.8439 Tests`.Test.Unit {
    @Test
    func `sealing draws no randomness of its own, so the same key, nonce and text seal to the same octets`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(1...32)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(Array(1...12)))
        let plaintext = Array("one message".utf8)
        let first = IETF.RFC.`8439`.AEAD.sealed(plaintext, key: key, nonce: nonce, associated: [7])
        let second = IETF.RFC.`8439`.AEAD.sealed(plaintext, key: key, nonce: nonce, associated: [7])
        #expect(first == second)
        #expect(first.count == plaintext.count + IETF.RFC.`8439`.Poly1305.length)
    }
}

extension `IETF.RFC.8439 Tests`.Test.Unit {
    @Test(arguments: [0, 1, 15, 16, 17, 31, 32, 33, 64, 1_024])
    func `the largest key and message have the tag of section 2.5's arithmetic on whole numbers`(length: Int) throws {
        let key = [UInt8](repeating: 0xff, count: 32)
        let message = [UInt8](repeating: 0xff, count: length)
        let tag = IETF.RFC.`8439`.Poly1305.tag(for: message, key: try #require(IETF.RFC.`8439`.Key(key)))
        #expect(tag == schoolbook(message, key: key))
    }

    @Test(arguments: [UInt64(1), 2, 3, 4])
    func `any key and message have the tag of section 2.5's arithmetic on whole numbers`(seed: UInt64) throws {
        var state = seed
        func octets(_ count: Int) -> [UInt8] {
            (0..<count).map { _ in
                state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                return UInt8(truncatingIfNeeded: state >> 56)
            }
        }
        for length in 0..<80 {
            let (key, message) = (octets(32), octets(length))
            let tag = IETF.RFC.`8439`.Poly1305.tag(for: message, key: try #require(IETF.RFC.`8439`.Key(key)))
            #expect(tag == schoolbook(message, key: key))
        }
    }

    @Test
    func `the key stream ends at the last block counter and is not taken again from block zero`() throws {
        let key = try #require(IETF.RFC.`8439`.Key(Array(0...31)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(Array(1...12)))
        let last = try IETF.RFC.`8439`.ChaCha20.applied(to: [UInt8](repeating: 0, count: 64), key: key, counter: .max, nonce: nonce)
        #expect(last == IETF.RFC.`8439`.ChaCha20.block(key: key, counter: .max, nonce: nonce))
        #expect(throws: IETF.RFC.`8439`.ChaCha20.Error.counterExhausted) {
            try IETF.RFC.`8439`.ChaCha20.applied(to: [UInt8](repeating: 0, count: 65), key: key, counter: .max, nonce: nonce)
        }
    }
}

extension `IETF.RFC.8439 Tests`.Test.Unit {

    @Test(arguments: Wycheproof.aead)
    func `Wycheproof ChaCha20-Poly1305 vectors`(_ test: Wycheproof.Test) throws {
        let key = try #require(IETF.RFC.`8439`.Key(hex(test.key)))
        guard let nonce = IETF.RFC.`8439`.Nonce(hex(test.nonce)) else {
            #expect(test.result == .invalid)
            return
        }
        let sealed = hex(test.ciphertext) + hex(test.tag)
        let associated = hex(test.associated)
        if test.result == .valid {
            #expect(try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: associated) == hex(test.message))
            #expect(IETF.RFC.`8439`.AEAD.sealed(hex(test.message), key: key, nonce: nonce, associated: associated) == sealed)
        } else {
            #expect(throws: IETF.RFC.`8439`.AEAD.Error.self) {
                try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: associated)
            }
        }
    }

    @Test(arguments: Wycheproof.stream)
    func `Wycheproof ChaCha20 counter vectors`(_ test: Wycheproof.Test) throws {
        let key = try #require(IETF.RFC.`8439`.Key(hex(test.key)))
        let nonce = try #require(IETF.RFC.`8439`.Nonce(hex(test.nonce)))
        if test.result == .valid {
            #expect(try IETF.RFC.`8439`.ChaCha20.applied(to: hex(test.message), key: key, counter: test.counter, nonce: nonce) == hex(test.ciphertext))
        } else {
            #expect(throws: IETF.RFC.`8439`.ChaCha20.Error.self) {
                try IETF.RFC.`8439`.ChaCha20.applied(to: hex(test.message), key: key, counter: test.counter, nonce: nonce)
            }
        }
    }
}
