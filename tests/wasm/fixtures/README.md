# Native codec golden bytes

The numbered files are retired wire formats kept as rejection fixtures. The browser must refuse them even when their metadata is well formed.

The tiny `.qpf` files exercise **metadata parsing only**. Their three payload
bytes are not cryptographic proofs. Inspection must always return
`verified: false`; real verification fixtures are qualified separately.

`signature-p2pkh` (Bitcoin Signed Message), `signature-p2wpkh` (BIP322) and
`signature-p2pkh-bip322` (explicit BIP322 Full alternative) use the v4
request and metadata-only proof format. QWC3 options select mode, profile
ID/version and signing kind explicitly. `signature.profiles` is the canonical
library's QSC1 descriptor/default table, not another crypto implementation.
These tiny proofs are never accepted as cryptographic fixtures. Separately
named real native proofs (`signature-p2pkh`, `signature-p2pkh-bip322`,
`signature-p2wpkh`, `signature-mixed`)
are generated into the build's `tests/wasm-real` by
`quietproof-browser-signature-test`; only public requests, proofs and provenance
are retained there. Private native authorisation inputs are temporary and never
served to either browser engine. Existing numbered fixture bytes are preserved.

The native browser codec test compares the wallet-signature fixtures byte for byte. To regenerate them from a signature-enabled build, run

```sh
cmake --build build-native --target quietproof-browser-codec-test
build-native/quietproof-browser-codec-test --write tests/wasm/fixtures
```

`tests/wasm/codec_test.cc` defines the exact source options, claims, time and
entropy. Chromium instantiates the real artifact with equivalent test-only host
sources and checks exact byte equality for every request family.
