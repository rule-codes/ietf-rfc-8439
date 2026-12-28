import Byte
import Foundation
import IETF_RFC_8439
import Test_Differential
import Testing

@Suite
struct `IETF.RFC.8439 Differential Tests` {
    static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

    static let seed =
        ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
        ?? .random(in: .min ... .max)

    static func bytes(_ input: [Byte], from start: Int, count: Int) -> [UInt8] {
        guard !input.isEmpty else { return [UInt8](repeating: 0, count: count) }
        return (start..<start + count).map { input[$0 % input.count].bitPattern &+ UInt8(truncatingIfNeeded: $0 / input.count &* 167) }
    }

    struct Case {
        var key: [UInt8]
        var nonce: [UInt8]
        var associated: [UInt8]
        var plaintext: [UInt8]
        var changed: Int

        init(_ input: [Byte]) {
            let choices = bytes(input, from: 0, count: 4)
            key = bytes(input, from: 4, count: 32)
            nonce = bytes(input, from: 36, count: 12)
            let rest = max(0, input.count - 48)
            let split = Int(choices[0]) % (rest + 1)
            associated = bytes(input, from: 48, count: split)
            plaintext = bytes(input, from: 48 + split, count: rest - split)
            changed = Int(choices[1]) << 8 | Int(choices[2])
        }

        func tampered(_ sealed: [UInt8]) -> (sealed: [UInt8], associated: [UInt8]) {
            var whole = sealed + associated
            whole[changed % whole.count] ^= 1 << UInt8(changed % 8)
            return (Array(whole.prefix(sealed.count)), Array(whole.dropFirst(sealed.count)))
        }
    }

    static func mine(_ input: [Byte]) -> [Byte] {
        let example = Case(input)
        guard let key = IETF.RFC.`8439`.Key(example.key), let nonce = IETF.RFC.`8439`.Nonce(example.nonce) else { return [] }
        let sealed = IETF.RFC.`8439`.AEAD.sealed(example.plaintext, key: key, nonce: nonce, associated: example.associated)
        let other = example.tampered(sealed)
        do throws(IETF.RFC.`8439`.AEAD.Error) {
            let opened = try IETF.RFC.`8439`.AEAD.opened(sealed, key: key, nonce: nonce, associated: example.associated)
            var accepted: UInt8 = 1
            do throws(IETF.RFC.`8439`.AEAD.Error) {
                _ = try IETF.RFC.`8439`.AEAD.opened(other.sealed, key: key, nonce: nonce, associated: other.associated)
            } catch {
                accepted = 0
            }
            return (sealed + opened + [accepted]).map { Byte(bitPattern: $0) }
        } catch {
            return []
        }
    }

    static func reference(
        _ input: [Byte],
        with cipher: Test::Test.Differential.Libcrypto.Cipher
    ) throws(Test::Test.Differential.Libcrypto.Error) -> [Byte] {
        let example = Case(input)
        let key = example.key.map { Byte(bitPattern: $0) }
        let nonce = example.nonce.map { Byte(bitPattern: $0) }
        let associated = example.associated.map { Byte(bitPattern: $0) }
        let plaintext = example.plaintext.map { Byte(bitPattern: $0) }
        let sealed = try cipher.seal(plaintext, key: key, nonce: nonce, associated: associated)
        let whole = sealed.text + sealed.tag
        let opened = try cipher.open(sealed.text, tag: sealed.tag, key: key, nonce: nonce, associated: associated) ?? []
        let other = example.tampered(whole.map(\.bitPattern))
        let changed = other.sealed.map { Byte(bitPattern: $0) }
        let accepted = try cipher.open(
            Array(changed.dropLast(16)),
            tag: Array(changed.suffix(16)),
            key: key,
            nonce: nonce,
            associated: other.associated.map { Byte(bitPattern: $0) }
        )
        return whole + opened + [Byte(bitPattern: accepted == nil ? 0 : 1)]
    }

    @Test
    func `ChaCha20-Poly1305 is libcrypto's and refuses a changed byte`() throws {
        let cipher = try Test::Test.Differential.Libcrypto.Cipher(.chaCha20Poly1305)
        print("ChaCha20-Poly1305: \(Self.count) inputs, seed \(Self.seed)")
        try Test::Test.Differential.check(Test::Test.Property(count: Cardinal(Self.count), seed: Self.seed), block: 64, Self.mine) {
            (input: [Byte]) throws(Test::Test.Differential.Libcrypto.Error) in
            try Self.reference(input, with: cipher)
        }
    }
}
