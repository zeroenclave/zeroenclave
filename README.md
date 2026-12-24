<p align="center"><img src="assets/logo/zero-enclave-icon-512.png" width="128" alt="Zero Enclave icon"></p>

<h1 align="center">Zero Enclave</h1>

<p align="center"><strong>Private by design.</strong><br>
Encrypted vault for photos, videos, documents and notes on iPhone. No account, no ads, no tracking.</p>

<p align="center"><a href="https://zeroenclave.com">zeroenclave.com</a> · <a href="https://apps.apple.com/app/id6832976447">App Store</a></p>

---

Everything is encrypted on the device: Argon2id, HKDF-SHA256 and AES-256-GCM in a Rust core. Data leaves the device only through an export or, if turned on, encrypted through Enclave Link: to your own iCloud or to an [Enclave Link Server](https://github.com/zeroenclave/enclave-link-server) you run yourself. [How the cryptography works](https://zeroenclave.com/en/cryptography)

This repository receives one commit per App Store release, matching the code of that build.

| Path | Content |
|---|---|
| `core/` | Rust crate `zeroenclave-core` |
| `bindings/` | UniFFI bindings, XCFramework for Swift |
| `apple/` | SwiftUI app for iPhone |
| `test-vectors/` | cross-platform test vectors |

- **Security:** report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
- **Contributing:** issues are welcome, pull requests are not accepted for now, see [CONTRIBUTING.md](CONTRIBUTING.md).
- **License:** [GNU GPL v3.0](LICENSE). The name "Zero Enclave", the app icon and the files in `assets/logo/` are not covered by this license and may not be used for derived works. The word lists for passphrases (`apple/ZeroEnclave/passphrase-words-*.txt`) are partly taken from [BIP-39](https://github.com/trezor/python-mnemonic) (MIT) and [dys2p wordlists-de](https://github.com/dys2p/wordlists-de) (CC0).
