---
title: Use the browser request and verifier
description: Create a public request, generate a local browser proof, then check the returned proof under independent expectations.
---

# Use the browser request and verifier

Create a public `.qpr` request, send it to the prover, and import the returned
`.qpf` proof. Sign in your wallet and generate the proof on the browser proving page.
**Never enter a spend key, seed phrase, wallet password or RPC credential into
the browser tool.**

The tool runs locally in your browser. It has no challenge/acceptance server,
proof-upload endpoint or global nonce registry. Cryptographic checking and
explorer-reported output status are separate results. Neither authorizes a
business decision or establishes exclusive control, ownership or solvency.

## Before starting

| Boundary | Browser support |
| --- | --- |
| Networks | Mainnet and signet; choose explicitly. A `tb1` address does not identify signet by itself. |
| Scripts | Native P2WPKH and compressed-key P2PKH, including mixed claims sharing one fingerprint. A P2PKH address alone cannot establish key encoding. |
| Claim count | One or two addresses sharing a key hash; select 1–16 exact outputs with one key fingerprint. No automatic output selection. |
| File sizes | PoKC (key control) and PoSC (signature custody) both exchange a small public `.qpr` request and a large `.qpf` proof envelope. Recorded one-claim browser fixtures: PoKC **199 B / 46,879,508 B**; PoSC **192 B / 49,727,698 B** (request / proof file). Request text differs; these are fixture sizes, not fixed format overheads. See the [comparison and max16 sizes](/performance#browser-comparison-pokc-and-posc). |
| Unsupported | P2SH, P2WSH, P2TR, uncompressed-key P2PKH and other scripts; historical snapshot and bridge verification. Metadata inspection is not acceptance. |
| Browsers | Current v4 routing was qualified in isolated desktop Chromium. Earlier WebKit qualification does not establish current v4 coverage; Firefox remains unqualified. |
| Resources | PoKC proof files are roughly 44.71 MiB; PoSC proof files roughly 47.42 MiB. Both can take minutes. Measured PoKC linear allocation is about 0.95 GB and PoSC max16 peaks at 1,301,413,888 B; the module maximum is 2 GiB, **plus** browser, file and JavaScript memory. These are not process RSS or total-RAM requirements. |

Use a desktop with ample available memory and run one proof at a time. A
390-pixel layout does not qualify a phone or a low-RAM device. Physical mobile/
low-memory hardware and actual screen-reader use remain unqualified. See the
[named environments, measurements and limits](/performance#browser-resource-boundary).
Trust the origin delivering the application and its assets; a compromised site
can replace the verifier and results.

## 1. Create and retain the request

1. Open [Create a request](/request), choose **Bitcoin network**, and enter one or
   two **Bitcoin addresses** sharing the same key fingerprint, one per line.
2. Select **Look up outputs**. This explicit action sends the addresses to the
   displayed public explorer. Editing the form alone does not query it.
3. Review and select the exact disclosed outputs. Check scripts, amounts,
   confirmations and the total against your own intended claim. The explorer is
   a trusted data source here, not independently validated chain consensus.
4. Set **Intended verifier**, **Purpose**, the exact **Message**, and **Request
   lifetime in seconds**. The browser default is 900 seconds (15 minutes); the allowed range is
   1–86400. Allow enough time for proving and verification while
   keeping your own freshness policy short.
5. Select **Create request**, review **Canonical request preview**, and download
   the `.qpr`. Keep your original file as the verifier's independent expectation
   before sending a copy to the prover.

Nonce generation uses browser cryptographic randomness. Creation and expiry use
the device clock, which is untrusted. **Regenerate request** makes a new nonce;
it does not extend an existing proof. Changed inputs invalidate the preview and
download. If a request expires, obtain a new request and a new proof rather than
editing its bytes or changing a clock.

The request discloses outpoints, amounts, script kinds, key fingerprints,
verifier/purpose and a message hash. Send it through an appropriate channel and
restrict retention: it links a counterparty to disclosed coins.

Standard artifacts default to **Signature custody (PoSC)** and show a signing
kind and profile. P2PKH defaults to Bitcoin Signed Message; P2WPKH to BIP322.
Mixed-kind requests need explicit signer/profile selection. The single PoSC
format is v4; reissue old v3 exchanges. Retain the exact downloaded request.
See the measured [wallet/profile matrix](./sparrow#observed-compatibility).
The website uses PoSC throughout. A signature can be delegated for the same request. It does not establish exclusive control or solvency.

## 2. Sign in your wallet and prove in the browser

After creating the request, **Sign this request in your wallet** shows the
exact 88-character message and a **Copy signing message** button. The message
is derived from the downloaded request bytes, not from the optional context
message field. Editing or expiring the request removes these instructions.

For native P2WPKH BIP322 Simple and compressed P2PKH legacy signatures, copy
the complete **Bitcoin Core or Bitcoin Roots** RPC command. It fills in the
selected address and exact message, connects to localhost, and selects the
network's default port (8332 mainnet, 38332 signet). Use your wallet's
`bitcoin-cli` with its normal local RPC authentication. Load and unlock the
signing wallet first; with multiple loaded wallets, add
`-rpcwallet="WALLET_NAME"` before `signmessage`. BIP322 Simple requires a
Core/Roots build that supports BIP322 in this RPC.

For **Sparrow**, open **Tools → Sign/Verify Message**, enter the displayed
address, paste the copied message, and choose **BIP322 Simple** for P2WPKH or
**Standard (Electrum)** for the legacy P2PKH profile. Sparrow has no equivalent
public signing RPC. The explicit P2PKH BIP322 Full alternative requires native
authorization instead; the page does not offer an incompatible `signmessage`
command. Signature imports cannot change the request's selected procedure.

Open [Generate a proof](/prove) on a desktop with ample free memory. Choose the exact request, review the signer, verifier, expiry and disclosed outputs, then paste the wallet result. The prover accepts prefixed and unprefixed BIP322 Simple (P2WPKH), BIP322 Full (P2WPKH or compressed P2PKH), and compact Bitcoin Signed Message signatures for the corresponding P2PKH profile. A matching Sparrow signature JSON export is also accepted. No private key, receipt file, explorer or RPC credentials are needed. Keep this tab open until you can download the public `.qpf`. Send it to the verifier and keep the wallet signature private.

## 3. Import and choose independent expectations

Open [Verify a proof](/verify) and select **Proof file (.qpf)**. The file ceiling
is 134221889 bytes, checked before reading and enforced again by WASM. Choose your independently retained original request (at most 4096 bytes). Its canonical bytes, including nonce and claims, must match.

**Inspect proof and policy** decodes metadata and checks the selected binding.
The heading **Inspection only · cryptography not checked** means exactly that.
A matching inspection does not establish spend-key knowledge or chain state.

## 4. Verify and read each result separately

Choose **Verification network (chosen independently)**. It must match your
expected request or context. Review **Minimum confirmations**, **Minimum unspent
total (sats)** and **Maximum observation age** (1–300 seconds).

| Action/result | What it establishes |
| --- | --- |
| **Verify offline** | Runs real proof cryptography and expected-policy checks without explorer access. Chain status stays **Unavailable**. |
| **Verify and check explorer** | After independent policy and real cryptography pass, fetches fresh exact-claim observations from the displayed provider. Requires the explicit explorer checkbox and verification action. |
| **Proof cryptography: Valid** | The supported proof relation passed. Read expected policy and chain status separately. |
| **Independent expected policy: Matched at check time** | The chosen expectations/time checks matched at that time; device time is untrusted and expiry can change while the page is open. |
| **Reported unspent under selected limits** | The selected explorer reported matching observations. They are trusted and non-atomic, not strict current/historical chain validity or an authenticated snapshot. |
| **Invalid**, **Rejected**, **Not checked to completion**, **Reported spent**, **Unavailable** or **Inconclusive** | Do not reinterpret these as acceptance. Correct policy/input, obtain a fresh request, retry or investigate as appropriate. |

The result shows the provider, observation window, selected limits and separate
totals when available. A funding block is not a current chain snapshot. Coins
can move between observations or after any check. The browser never returns the
native verifier's strict `valid_current`/`valid_historical` authorization result;
public reports always have `authorizes:false`.
A separate application must supply any acceptance policy and durable replay
control it needs.

Phase and elapsed-time feedback is not a completion percentage. **Cancel
verification** terminates the worker. File/network/policy changes invalidate
pending work and old results; retries use a fresh worker. Verification has a
five-minute operation deadline. On timeout or allocation failure, cryptography
is incomplete; use a supported device or investigate before retrying. No smaller
circuit or weaker proof is substituted.

## Privacy, connectivity and local history

The pinned providers are `https://blockstream.info/api` (mainnet) and
`https://blockstream.info/signet/api` (signet). Address lookup reveals the
selected addresses. After valid cryptography, fresh observations reveal claim
transaction IDs/output indices. Requests are credential-free GETs without
proof/request bodies, private keys or wallet credentials. There is no provider
fallback or browser RPC endpoint. Provider availability, rate limits and CORS
can fail; a local pass does not establish production-origin CORS/headers.

Offline means no explorer access. The application, worker and WASM asset must
still be locally available: use a complete artifact served from loopback HTTP
for disconnected work, not an unsupported `file://` page or a promise that the
ordinary browser cache is complete. Building/local preview uses Node; the
deployed artifact needs only a static HTTP(S) host. See
[build and local preview](/wasm-build#build-and-preview-the-complete-static-artifact).

Local history is off by default, unencrypted and limited to the browser profile
and origin. Opt-in can retain up to eight requests and 24 check markers, not
proof bodies or keys. Explicit save/select, repeat warnings, delete and clear
are conveniences. Other profiles/devices/origins, cleared/blocked storage,
private sessions and eviction can lose them; same-origin code can edit them.
Local history is not global nonce consumption, identity authentication or an
acceptance record. Keep your own controlled request/proof/policy/software
evidence and protect its disclosed wallet links.

For operator trust and response-header limitations, read
[browser security and hosting](/browser-security). To exercise the complete
handoff without real coins, live provider access or private wallet material, use the
[public disposable fixture roundtrip](/wasm-build#public-fixture-roundtrip).
