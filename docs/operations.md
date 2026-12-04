---
title: Operations and production controls
description: Browser/static operating boundaries and native Core RPC configuration, policy, recovery and release gates.
---

# QuietProof operations

The native verifier uses the original request, a Bitcoin Core node and a durable nonce store. See the [complete CLI workflow](./guide/signature-possession).

## Native RPC configuration

Use a trusted, fully validated Core 28+ node with `server=1`, running under the
same user as QuietProof. Live compatibility tests cover pinned Core 28.3 and
30.3. Chain identity and a stable tip alone do not prove synchronization or
server identity. The adapter does not parse `bitcoin.conf`, discover containers
or Snap layouts, or probe alternate endpoints/networks after a failure.

| CLI network | Core `chain` | Default loopback RPC port | Cookie relative to base datadir |
| --- | --- | ---: | --- |
| `mainnet` | `main` | 8332 | `.cookie` |
| `testnet3` (`testnet` alias) | `test` | 18332 | `testnet3/.cookie` |
| `signet` | `signet` | 38332 | `signet/.cookie` |
| `regtest` | `regtest` | 18443 | `regtest/.cookie` |
| `testnet4` | `testnet4` | 48332 | `testnet4/.cookie` |

Default URLs are `http://127.0.0.1:PORT/`. The default base datadir is
`$HOME/.bitcoin` on Linux or `$HOME/Library/Application Support/Bitcoin` on
macOS. Unsupported home/platform resolution requires an explicit path.
Pass the **base** datadir, not its `signet`/`regtest` subdirectory.

| Option | Scope and behavior |
| --- | --- |
| `--rpc-datadir DIR` | Address discovery/native verify; base directory for deterministic cookie lookup. |
| `--rpc-cookie FILE` | Explicit credential file; takes precedence over datadir lookup. |
| `--rpc-url URL` | Explicit numeric IPv4/IPv6 loopback HTTP root URL and port; no credentials, hostname, query or fragment. |
| `--rpc-timeout SECONDS` | Ordinary RPC deadline, default 30 seconds. |
| `--rpc-scan-timeout SECONDS` | Discovery only; scan deadline, default 600 seconds. |
| `--rpc-wallet NAME` | Selects an already loaded wallet for discovery or proving. |
| `--min-confirmations N` | Discovery defaults to 1 and requires at least 1; verification separately reapplies its local threshold (default 1). |
| `--network NAME` | Required for discovery; optional local assertion on verify, checked before RPC. Otherwise verify uses the statement network and requires that exact Core chain. |

Deadlines must be positive and at most 86,400 seconds. Connect timeout defaults
to 5 seconds in the C++ config. Use a supported patched libcurl; 7.62 is an API
compatibility floor, not a recommendation to deploy an old release.

For a nondefault node:

```sh
build/quietproof utxos --network signet --address tb1q... \
  --rpc-datadir /srv/bitcoin --rpc-url http://127.0.0.1:38333/
build/quietproof challenge create --network signet --address tb1q... \
  --verifier example.org --purpose proof-of-funds --message 'Proof of control' \
  --output request.qpr --rpc-cookie /private/node.cookie \
  --rpc-url 'http://[::1]:38333/'
```

For multiple nodes, configure each endpoint and cookie explicitly. For a remote
node, use an explicitly managed local tunnel and credential file; arbitrary
remote HTTP/TLS endpoints are outside this adapter's scope. Cookie Basic auth
authorizes the client to Core. It does not authenticate a server against a
malicious local process; choosing and protecting the endpoint remains the
operator's responsibility.

Cookies must be regular files owned by the effective user with no group/other
permissions. The final component cannot be a symlink. The client reads at most
4 KiB, rejects malformed credentials and rereads the file on every request for
rotation. Group-shared Core cookies fail explicitly: use same-user operation
or an owner-only explicitly managed credential file. Never put credentials in
URLs, arguments, environment variables, logs or proof files. There is no
`--rpc-password` option. Owned buffers are erased where practical; libcurl does
not guarantee complete credential memory erasure.

The transport disables proxies (including proxy environment variables),
redirects, netrc and compressed responses. Each response body is capped at
1 MiB, headers at 32 KiB and JSON nesting at 64. Requests use strict JSON-RPC
2.0 IDs/envelopes and exact decimal-to-satoshi parsing. A timeout or error does
not trigger a retry, port/network fallback or legacy invocation.

## Discovery costs and coverage

Default discovery uses `validateaddress` and one `scantxoutset` address
descriptor. Discovery supports canonical native P2WPKH and P2PKH scripts.
Proving requires a compressed public key; a P2PKH script alone cannot establish
its encoding. P2SH, P2WSH, P2TR and arbitrary scripts/descriptors are unsupported.
A `tb1` prefix alone cannot select between testnet3, testnet4 and signet; select
the network and validate the node chain.

A scan visits the whole UTXO set, including unrelated outputs. It may take
minutes and compete for disk/cache resources. It excludes mempool-only outputs.
Confirmations derive from the scan height; eligible compatible outputs are
then independently rechecked at one current tip. A tip advance does not cause
another full scan. A disappeared output or inconsistent tip fails the whole
recheck, rather than silently dropping a candidate.

Only after discovery/rechecks finish does challenge creation generate nonce
and timestamps. The scan observation is not a historical snapshot and does not
become authoritative evidence at verification time.

Wallet mode avoids the full-set scan:

```sh
build/quietproof utxos --network signet --address tb1q... --rpc-wallet watch
build/quietproof challenge create --network signet --address tb1q... \
  --rpc-wallet watch --verifier example.org --purpose proof-of-funds \
  --message 'Proof of control' --output request.qpr
```

The wallet must already be loaded, track the address and have completed any
necessary rescan. QuietProof never creates, loads or imports wallets and never
falls back to a scan. It requests safe outputs for that address using
`listunspent`, excluding unsafe, locked and immature coins. Public-only watch
wallets are supported; the `spendable` flag is not an eligibility filter.
Wallet results describe tracked wallet coverage, not exhaustive address funds.
Use this mode for an already tracking wallet or arrange discovery outside
high-frequency request handling; no persistent index/cache is provided here.

`utxos` JSON reports integer satoshis, `script_type`, public `key_hash`/outpoints,
confirmations (with `program` retained as an alias for `key_hash`),
source, exclusions, observation identity, recheck and challenge compatibility.
A valid empty set or more than 16 eligible outputs can exit 0 diagnostically.
Challenge creation rejects both. No largest/first-16 selection occurs. Generic
challenges also permit exactly one distinct program, reject duplicates and
check aggregate MAX_MONEY. Advanced callers can explicitly select manual
claims; subsets require their own rechecks. Verification always looks up the
actual proof claims afresh.

A busy scan may belong to another client. A timeout/disconnect can leave Core
scanning. QuietProof never polls, retries or sends an automatic abort. With
your node-administration tool, inspect `scantxoutset status`; wait for the scan
owner, or deliberately use `scantxoutset abort` only when authorized to cancel
that scan. Increase the separate deadline or choose a tracking wallet before
starting a new request. No mainnet/signet scan-latency guarantee is made.

## Errors and recovery

Successful CLI commands emit JSON on stdout; discovery diagnostics use stable
error categories on stderr. Discovery uses exit 64 for usage, 65 for bad
input/data and 74 for operational failures. Native verification preserves the
existing result JSON and exit codes; RPC failures usually become
`state_inconclusive` with redacted stderr details.

| Situation | Meaning and recovery |
| --- | --- |
| Invalid/wrong-network address | Check the full address/checksum and explicit network; no prefix-based network inference. |
| Unsupported script | Use native P2WPKH or compressed-key P2PKH; uncompressed P2PKH, wrapping, multisig, P2WSH and P2TR are unsupported. |
| No eligible outputs | Check funding, confirmed state and minimum confirmations; a diagnostic empty set is not a challenge. |
| Too many outputs | More than 16 cannot become an ordinary address challenge; an advanced explicit subset is a separate caller decision. |
| Missing/insecure cookie or authentication failure | Fix the explicit path, user ownership/mode or rotated credential; never try another node automatically. |
| Wrong Core chain | Correct the configured endpoint/network. `--network` on verify also asserts local policy before RPC. |
| Connection refused/unavailable | Restore the selected node/tunnel; failed evidence does not consume the nonce. |
| Scan busy/timeout/incomplete | Coordinate with the scan owner; check status, wait or deliberately abort only your authorized scan. No automatic retries. |
| Response too large/malformed | Inspect the node/version and response budget; no truncated or partially decoded result authorizes anything. |
| Tip changed/output disappeared | Recheck current state and create a fresh request when appropriate; no automatic rescan or claim dropping. |
| `stale_snapshot` (exit 4) | Evidence fails the locally required confirmation threshold, even for a current-tip proof. |
| `state_inconclusive` (exit 5) | Current evidence is absent, unavailable or inconsistent, or fails an amount/value requirement; never treat it as spending proof. |
| `invalid_proof` (exit 67) | Includes cryptographic failure, local metadata/time-policy mismatch, wrong asserted network or replay; inspect policy and the nonce store. |
| `malformed_statement` (65), `unsupported` (66) | Invalid encoding or unsupported version/circuit; reject and obtain compatible input. |
| `bridge_rejected` (6) | Required independent bridge authorization is absent or rejected; a key proof alone never authorizes issuance. |

Only `valid_current` (0), or a deliberately supported `valid_historical` (1)
from an independent historical integration, is an authorization outcome. Keep
proof parsing/verification under CPU and memory quotas. Persist the request,
proof, result, node identity/tip, software/circuit identity and policy version
in a controlled audit log; never log secrets or RPC credentials. Monitor
outpoints after acceptance when continued availability matters.
