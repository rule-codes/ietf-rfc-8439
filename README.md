# ietf-rfc-8439

An independent implementation of IETF RFC 8439. Not affiliated with, endorsed by or certified by the IETF.

Swift implementation of RFC 8439: ChaCha20 and Poly1305, and the AEAD that joins them.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Besides its own tests, this package is covered by the public test data of Wycheproof.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-8439", branch: "main")`
- `.product(name: "IETF RFC 8439", package: "ietf-rfc-8439")`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 8439` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_8439

- `IETF.RFC.8439` (enum)
- `IETF.RFC.8439.AEAD` (enum)
- `IETF.RFC.8439.AEAD.Error` (enum)
- `IETF.RFC.8439.ChaCha20` (enum)
- `IETF.RFC.8439.ChaCha20.Error` (enum)
- `IETF.RFC.8439.Key` (struct)
- `IETF.RFC.8439.Nonce` (struct)
- `IETF.RFC.8439.Poly1305` (enum)
