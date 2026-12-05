---
title: Sign and prove with the CLI
description: Sign a request in your wallet, pass a private receipt to the prover and check the proof against the original request.
---

# Sign and prove with the CLI

The CLI lets you prove you have a valid wallet signature for the verifier’s exact request. It does not prove private-key knowledge or signing time. A private
receipt lets another native prover answer the same request.

Requests use the **v4** format. Reissue old v3 requests and their signatures, receipts
and proofs. Compressed P2PKH defaults to `bitcoin-message-ecdsa-v1`; P2WPKH
defaults to `bip322-ecdsa-v1`. See measured [stock Core](./core-signing) and
[Sparrow](./sparrow#observed-compatibility) instructions. Both procedures use one
unchanged ECDSA/HASH160 circuit, 53 public inputs and one proof per request.

## Build the standard capability

Use the pinned base SDK installed as described in the README. No optional SDK
ECDSA package is required. In separate fresh build directories:

```sh
cmake -S . -B build-signature -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=/path/to/longfellow-prefix \
  -DQUIETPROOF_BUILD_RPC=ON
cmake --build build-signature --parallel 2
cmake -S . -B build-signature-offline -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=/path/to/longfellow-prefix \
  -DQUIETPROOF_BUILD_RPC=OFF
cmake --build build-signature-offline --parallel 2
```

Installed CMake
consumers request `COMPONENTS signature` and link
`LongfellowZKQuietProof::signature`; requesting only the base component does not
discover signing/oracle packages. The test-only libsecp256k1 oracle is not an
installed production dependency.

## Try stock Core32.1 on isolated regtest

Start the [disposable regtest node](./getting-started) and keep the same Bash session open.

Create a separate disposable signing address in the tutorial's funding wallet:

```sh
QP_SIGNATURE="$(pwd)/build-signature/quietproof"
QP_OFFLINE="$(pwd)/build-signature-offline/quietproof"
SIGN_ADDRESS=$(core -rpcwallet=funding getnewaddress '' bech32)
core -rpcwallet=funding sendtoaddress "$SIGN_ADDRESS" 1 >/dev/null
core generatetoaddress 2 "$MINER" >/dev/null
"$QP_SIGNATURE" challenge create \
  --signing-kind p2wpkh --network regtest --address "$SIGN_ADDRESS" \
  --verifier example.org --purpose proof-of-funds --message 'Signature demo' \
  --expires-in 3600 --output "$DEMO/expected.qpr" --rpc-wallet funding \
  --rpc-url "$RPC_URL" --rpc-datadir "$DEMO"
```

The verifier retains `expected.qpr` independently before sending the prover a
copy. The selected kind must occur in the claims and be available in the selected
wallet. Homogeneous claims infer that kind when `--signing-kind` is omitted;
mixed claims require an explicit signing kind and profile. For P2PKH, create a `legacy` address and select `p2pkh`; a
`wpkh` descriptor does not imply a `pkh` alias. Review network, audience, purpose,
nonce/expiry, amounts and exact claims through trusted request creation records.
Use `quietproof inspect FILE` to read the public metadata in a v4 request or proof. Both the CLI and the browser can show these details before you verify the proof.

## Local wallet proving or private receipt delegation

For external signing, use a request for an address already controlled by that
signer. Export the exact 88-byte application message:

```sh
"$QP_SIGNATURE" signing-material --request "$DEMO/expected.qpr" \
  --output "$DEMO/message.txt"
```

Sign `quietproof:signature:v4:` plus all 64 lowercase digest hex digits, without
a newline. The human request label is not the signing message. Keep
its signature in a current-owner owner-only file, then import it:

```sh
"$QP_SIGNATURE" import-signature --request "$DEMO/expected.qpr" \
  --signature-input "$DEMO/private-signature.txt" --signature-format bip322-simple \
  --receipt-output "$DEMO/private.qpa"
```

For a default P2PKH request use `--signature-format bitcoin-message` instead.
The importer accepts Bitcoin Signed Message, BIP322 Simple/Full or `sparrow-json` wrappers;
metadata cannot override request/address/network checks. Sparrow2.5.6 produces
compatible P2WPKH Simple and compressed-P2PKH Standard/Electrum signatures for
their respective profiles. P2PKH BIP322 Full is an explicit request alternative
qualified with Core; Sparrow cannot produce Full. Taproot/Schnorr has no Quietproof proof relation.
Follow [Sparrow on signet](./sparrow) for the tested disposable-wallet walkthrough;
the detailed compatibility matrix is recorded in repository `scripts/sparrow_signer.md`.
Use the imported receipt in the offline proving command below. No wallet or RPC
credentials are needed for message export, signature import or receipt-only proving.

Local signing and proving:

```sh
"$QP_SIGNATURE" prove \
  --request "$DEMO/expected.qpr" --output "$DEMO/online.qpf" \
  --rpc-wallet funding --rpc-url "$RPC_URL" --rpc-datadir "$DEMO"
```

Alternatively, export an owner-only private capability and prove natively on a
machine with no RPC support. These commands deliberately use different output
names because existing destinations are never overwritten:

```sh
"$QP_SIGNATURE" authorize \
  --request "$DEMO/expected.qpr" --receipt-output "$DEMO/private.qpa" \
  --rpc-wallet funding --rpc-url "$RPC_URL" --rpc-datadir "$DEMO"
"$QP_OFFLINE" prove \
  --request "$DEMO/expected.qpr" --receipt-input "$DEMO/private.qpa" \
  --output "$DEMO/delegated.qpf"
```

Only the selected stock wallet signs. Unlock it separately if necessary; this
path never unlocks, exports keys, funds or broadcasts. BIP322 uses a fixed
synthetic zero-value transaction; the P2PKH default uses `signmessage`. Neither spends the coins named in the request. If signing fails, the CLI stops without switching script kinds or exporting the key.

`private.qpa` holds the signature and public key in plaintext. The CLI accepts only a regular file of at most 4096 bytes, owned by the current user with no group or other permissions. Anyone holding a copy can make another proof for the same request. A fresh request requires a new signature. Transfer
only to the intended native prover and remove private copies under your own
retention policy. Never upload it to the browser, publish it, put it in logs or
embed it in a proof. Owned CLI buffers are cleared where implemented, but SDK,
JSON/library/allocator copies and OS/swap can retain witness data; no complete
RAM-erasure guarantee is offered.

## Verify with retained authority and durable replay state

For the delegated result (use `online.qpf` instead for the local alternative):

```sh
"$QP_SIGNATURE" verify "$DEMO/delegated.qpf" \
  --expected-request "$DEMO/expected.qpr" --network regtest \
  --verifier example.org --purpose proof-of-funds --max-lifetime 3600 \
  --nonce-store "$DEMO/signature-nonces" --rpc-url "$RPC_URL" --rpc-datadir "$DEMO"
```

Expect `valid_current` only after proof, exact real-output checks and final
expiry/replay acceptance. The durable nonce store is a file. Acceptance rechecks
time under its lock and appends/fsyncs before success; preserve it across
restarts. Verifying another proof for the same request with the same store is
a replay rejection. Each later engagement needs a fresh independent request.

Native validated-current policy requires IBD false, a validated **active**
Core32 chainstate and a common fresh tip around every output lookup. A validated
background AssumeUTXO chainstate is insufficient. Pruning may retain adequate
current UTXO evidence but does not provide historical evidence. Read
[exact chain, clock and provider policy](/security#chain-trust-and-provider-policy).
The reported `unspent_quantity` is not immediate spendability, reservation,
solvency or an atomic mempool snapshot. Missing/stale/provider evidence stays
inconclusive; synthetic zero values never enter the sum.

Only public `.qpr` and `.qpf` files belong in the
[browser handoff](./browser-tool). Signature mode requires the exact expected
request; browser provider qualification is trusted/non-atomic and always
`authorizes:false`, without validated-node or global replay acceptance. Native
proving, real receipts and wallet RPC stay native. The [native GUI](native-gui.md)
defaults to reviewing a v4 request and proving with its private receipt.

Stop only the tutorial's owned node and remove its disposable data with its
existing cleanup block. [Measured limits](/performance#proof-size-and-verification-time)
are host-specific observations. The original L5.3 integrated malicious
fresh-proof/advice attacks remain user-waived, unexecuted/unqualified; local
review is not an external audit or universal soundness theorem.
