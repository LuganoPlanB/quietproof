# Native wallet prover on Linux

The optional QuietProof Prover lets you review a public v4 request (`.qpr`). With your approval, it reads an owner-only private receipt (`.qpa`), makes the proof and verifies it locally before you save the public `.qpf`. The signer can give the receipt to someone else. The proof cannot establish who holds the spending key or who controls the funds.
Use the CLI or [browser request tool](browser-tool.md) to create requests.
Only native P2WPKH and compressed-key P2PKH outputs sharing one key hash are
supported, at most 16 per request. Different keys need separate proofs.

## Build and install

Prepare the C++20 compiler, CMake 3.20+, Ninja, pinned Longfellow SDK, a supported
patched curl development package and SDL2 2.0.22+ before configuring. The tested
Linux inputs are GCC 14.2.0, CMake 3.31.6, SDK
`d2b0fc515f8663e38c79a28e8900ce8438e0106e`, curl 8.14.1 and SDL2 2.32.10.
See `src/gui/vendor/PROVENANCE.md`, `src/gui/assets/DEPENDENCIES.md` and
`scripts/build-pins.json` for pinned sources, hashes and notices. There are no
runtime downloads and configure does not fetch dependencies.

```sh
cmake -S . -B build-gui -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DQUIETPROOF_BUILD_GUI=ON -DQUIETPROOF_BUILD_RPC=ON \
  -DCMAKE_INSTALL_PREFIX="$HOME/.local" \
  '-DCMAKE_PREFIX_PATH=/path/to/longfellow-prefix;/path/to/curl-prefix;/path/to/SDL2-prefix'
cmake --build build-gui --parallel 2
cmake --install build-gui
"$HOME/.local/bin/quietproof-prover-gui" --request /absolute/path/request.qpr
```

Installation includes the CLI, C++ packages, Inter/OFL, notices, operating guide,
Linux desktop launcher and the existing QuietProof icon. Put the prefix's `bin`
in PATH for the launcher; desktop discovery depends on your session's XDG data
directories. No privileged installation or desktop database update is needed.
Keep `bin` and `share` together when relocating a conventional prefix. Launch
from any working directory. The tested build still needs system runtime
libraries (`ldd` identifies them); it is not a universal static binary.

GUI defaults OFF. `QUIETPROOF_BUILD_GUI=OFF` preserves the headless CLI/library
build and avoids SDL discovery. `QUIETPROOF_BUILD_RPC=OFF` also requires GUI OFF.
WASI/browser builds remain separate and cannot enable this native GUI.

## Review and prove with a private receipt

Obtain the exact request and its receipt through native
[`signing-material` / `import-signature` or `authorize`](signature-possession.md).
Open the public request and review its network,
verifier, purpose, expiry, amounts and outpoints. Check the signing kind and profile against your
retained request. P2PKH defaults to Bitcoin Signed Message and P2WPKH to BIP322.
The request fixes that selection, and old v3 artifacts require reissuance. Enter the receipt's absolute
path and choose **Prove with receipt**. The file must be regular, owned by the
current user, with no group/other permissions. This worker makes no wallet RPC
calls and never unlocks a wallet or exports a key. Missing or incompatible
receipts cannot produce a proof.

Keep the private receipt in the native tools. A browser verifier needs only the public `.qpf` and its own copy of the `.qpr`.

## Save and independently verify

The success screen means native cryptography and exact reviewed-request binding
passed. It does **not** establish current chain state, freshness under a
verifier's policy, reserved coins, exclusivity, ownership or solvency. Public
proofs disclose outpoints, amounts and key hashes. An independent verifier
must supply its expected request/policy and current chain evidence; the CLI
`verify` command can return `valid_current` after exact UTXO checks and durable
nonce consumption. A spent output can leave cryptography valid while current
authorization is `state_inconclusive`. See [operations](../operations.md).

Save As retains only the verified public proof. Choose an explicit destination.
An existing file requires a second explicit approval bound to that exact path
and observed file identity; changing either requires another approval. Saving
uses a 0600 same-directory temporary file. A new destination is published
atomically with a hard link without replacement. An explicitly confirmed existing
regular file uses atomic rename after a path/identity recheck. The public proof
remains available for retry after an unwritable/missing directory or canceled dialog. Choose
a working path and retry without exporting the key or recomputing the proof.
An external process can still race the final POSIX comparison/rename. Publication
is the cancellation boundary: a late cancel leaves the complete published proof
intact. A late
directory-sync failure can mean publication happened but durability is uncertain:
inspect the destination before retrying, and keep a verified copy. Closing loses
the in-memory retained proof. Files never upload automatically.
