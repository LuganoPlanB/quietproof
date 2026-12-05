# QuietProof

QuietProof lets you answer a request about specific bitcoin without moving it or sharing your wallet signature. The proof shows that whoever generated it had a valid signature for the exact request and the Bitcoin key fingerprint it names.

The signer can give the signature to a colleague to generate the proof. Neither the signer’s identity nor exclusive access to the spending key follows from a valid proof. The verifier sees the named outputs and amounts and checks them independently against Bitcoin.

Use one request for up to 16 outputs sharing one compressed public-key hash. Supported scripts are native P2WPKH and compressed-key P2PKH.

## Browser request, prove and verify

The static website lets you create a request, make a proof and verify it on mainnet and signet. The verifier keeps the original `.qpr` and sends a copy. The signer opens that copy on the proving page, signs the displayed message in their wallet, and pastes the signature back into the page. Only the resulting `.qpf` goes back to the verifier. Only request discovery and optional chain observations contact the explorer. See the [browser guide](docs/guide/browser-tool.md) for supported signing formats and memory requirements.

Chromium/WebKit desktop qualification, substantial memory requirements, clock/
history/privacy limits and unsupported Firefox/mobile claims are documented in
the guide. [Build and preview the complete static artifact](docs/wasm-build.md#build-and-preview-the-complete-static-artifact)
with pinned WASI/source inputs, hashed assets, source/license notices and
provenance. Production requires only static hosting; Node is a build/preview
dependency. Scoped theme authorization for this deliverable is recorded in
[the permission notice](LICENSES/Plan-B-theme-permission.txt).
The native Core-backed workflow below has a different
chain-evidence and durable nonce boundary.

## Build

The native CLI requires C++20, CMake 3.20+, the installed LongfellowZK SDK and libcurl for Bitcoin Core RPC. The optional [Linux GUI](docs/guide/native-gui.md) can generate a proof from a private receipt.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  "-DCMAKE_PREFIX_PATH=/path/to/longfellow-prefix"
cmake --build build --parallel 2
```

The executable is `build/quietproof`.

For CMake consumers, request the `signature` component and link `LongfellowZKQuietProof::signature`. Build with `QUIETPROOF_BUILD_RPC=OFF` for offline proving from a receipt.

Create a request with `challenge create`. Homogeneous claims infer their signing
kind; mixed claims require `--signing-kind p2wpkh` (or `p2pkh`). The selected kind must occur among
the claims and actually be available in the signing wallet. Review the audience,
purpose, network, total satoshis and expiry displayed before authorisation.
Requests use the v4 format. P2PKH defaults to `bitcoin-message-ecdsa-v1`, P2WPKH to
`bip322-ecdsa-v1`. Mixed-kind claims also require an explicit profile. P2PKH
may explicitly request `--signing-profile bip322-ecdsa-v1` with Full transport.
Reissue rejected v3 requests and their signatures/receipts/proofs. Profiles and
raw Base64/helper JSON transports are distinct; all use one unchanged circuit.

```sh
# Local signing and proving with an explicitly selected stock Core wallet.
build/quietproof prove \
  --request request.qpr --output proof.qpf --rpc-wallet wallet-name

# Export a private capability for offline or delegated native proving.
build/quietproof authorize \
  --request request.qpr --receipt-output authorisation.qpa --rpc-wallet wallet-name
build/quietproof prove \
  --request request.qpr --receipt-input authorisation.qpa --output delegated.qpf

# External signing: export exact message bytes, then import a protected signature.
build/quietproof signing-material --request request.qpr --output message.txt
build/quietproof import-signature --request request.qpr \
  --signature-input private-signature.txt --signature-format bip322-simple \
  --receipt-output imported.qpa

# Verifier uses its own retained request, not a replacement from the prover.
build/quietproof verify delegated.qpf \
  --expected-request expected.qpr --network signet --verifier example.org \
  --purpose proof-of-funds --nonce-store ./signature-nonces
```

Use explicit local RPC options when the node is outside the default local cookie
location. Unlock the wallet separately if needed; signature mode never exports
keys, automatically unlocks, funds or broadcasts. Receipt-only proving also works
with `QUIETPROOF_BUILD_RPC=OFF` and needs no wallet credentials. Outputs use new
owner-only files; existing destinations are never replaced. Receipt imports must
be regular owner-only files owned by the current user, bounded to 4 KiB.

The `.qpa` receipt reveals the signature and public key to its holder and permits
delegated proving for the same request. Keep it private; share the public `.qpf`
proof separately. Signature possession does not establish private-key knowledge,
exclusive control, reserved funds or signing time. Current-funds acceptance still
requires expected-request, chain-state and replay policy; creating a proof alone
does not establish that acceptance.

Run `quietproof inspect FILE` to read the public metadata in a v4 request or proof. Inspection leaves `proof_verified` false. Use `verify` to check the proof. The dedicated browser prover accepts the wallet signature locally. Wallet RPC and private receipt files are native interfaces. See [state trust and privacy](docs/security.md) and
[measured signature resources](docs/performance.md#proof-size-and-verification-time).

## Further reading

- [Build and run an isolated regtest](docs/guide/getting-started.md)
- [Sign with Bitcoin Core](docs/guide/core-signing.md) or [Sparrow](docs/guide/sparrow.md)
- [Native verifier policy and replay protection](docs/guide/signature-possession.md)
- [Proof limits](docs/limitations.md) and [performance](docs/performance.md)
- [Public protocol and reference model](spec/README.md)
