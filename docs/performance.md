# Performance

## Native desktop

On 2 November 2026, three native Release runs on an AMD Ryzen 7 PRO 8700GE (Linux x86-64, GCC 14.2.0) averaged 42.163 seconds to prove and 32.585 seconds to verify one native SegWit claim. The request was 228 bytes and the proof file averaged 47.42 MiB. Signing and chain checks were outside the timed interval. Verification followed proving in the same process.

## Browser resource boundary

Use a desktop with room for the proof, the browser and up to 2 GiB of WebAssembly linear memory. Run one operation at a time. Linear memory is only one part of total process memory. [Browser workflow and supported formats](./guide/browser-tool).

<span id="posc-signature-possession-measurements"></span>

### Proof size and verification time

These browser measurements were recorded on 1 November 2026.
The [machine-readable measurement record](https://github.com/LuganoPlanB/quietproof/blob/8c3a711e9556f9032632d57e2279b1beed489113/docs/public/references/signature-resources-2026-11-01.json)
contains each lifecycle record, source hashes, full build provenance, proof/request
hashes, host and engine identities and exact original times. Retained ON report
SHA256 is `101d6506e2c222b0b253c4085282df0db47382d7ab93d0971061edb933bdebb5`.

The host was Linux x86_64 kernel 6.12.113+deb13-amd64, AMD Ryzen 7 PRO 8700GE,
16 logical CPUs, 66,422,718,464 B host RAM; Node 24.22.2/Playwright 1.61.1.
The signature-enabled WASI 34/clang 23.1.0 reactor was 1,736,785 B, SHA256
`2c35f1fa6a6394931930111cd91f367bf06e047eb1b9e4d457fd1bf33c8357b0`.
It uses Release, RPC OFF and explicit signature ON, the pinned base SDK
`d2b0fc515f8663e38c79a28e8900ce8438e0106e`, unchanged rate 4/queries 128,
CRT/security guards and a 16 MiB initial/2 GiB maximum linear memory. Source hashes
bind the accepted candidate `c3be863b643d32654728dc415ab3b44f6a5fe17e`;
later packaging-only CMake changes have separately checked recipe equivalence.

| Measured proof | Claims / keys | Request `.qpr` bytes | Proof file `.qpf` bytes | Chromium 149.0.7827.55 first verify | WebKit 26.5 first verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| Signature P2PKH | 1 / 1 | 192 | 49,727,346 | 118.388s | 123.931s |
| Signature P2WPKH | 1 / 1 | 192 | 49,727,698 | 118.364s | 123.623s |
| Signature mixed | 2 / 1 | 257 | 49,728,563 | 117.471s | 123.821s |
| Signature maximum | 16 / 1 | 1,167 | 49,729,089 | 115.068s | 123.440s |

All rows ran real verification. Max16 is an actual 16-output single-key request,
not a modeled/scaled result; more outputs do not add independent keys.
Its same-worker repeats took 113.753 s/122.852 s (Chromium/WebKit), with peak
observed linear allocation 1,301,413,888 B in both engines, versus 1,299,709,952 B
on first verification. Growth was 1,703,936 B, below the unchanged 16 MiB repeat
budget. These bytes are **not RSS, total browser memory or JS heap**. Full-file
buffers, engine/code, OS and other processes add memory outside this measure.

Both engines completed the full lifecycle for the 16-output fixture. The three smaller fixtures were timed on their first verification. The figures describe the builds identified above.
