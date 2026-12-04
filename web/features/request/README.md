# Request feature

`RequestForm.vue` is the `/request` feature entry in the existing VitePress site.
`form.mjs` owns selection and context rules; `download.mjs` creates and inspects
canonical request bytes in the existing WASM worker. Public lookup uses the provider feature's public
`setupProvider` entry and disposes it on input/network changes and unmount.
Construction and editing perform no explorer fetch.

The website uses signature custody throughout.
`signing.mjs` derives the exact v4 application message from canonical request
bytes and binds wallet instructions to the selected address/profile/network.
`SigningInstructions.vue` offers exact-message and RPC-command copy actions,
with manual-copy fallback. Regeneration, edits and expiry clear old guidance.
P2PKH BIP322 Full never suggests the incompatible `signmessage` transport.

The optional [local history feature](../history/README.md) keeps canonical
requests only after opt-in, with an explicit save action for an existing preview.
Saved requests can be explicitly selected on `/verify` after external proving.
History is unencrypted, bounded and local to one browser profile/origin; deleting
or clearing it cancels pending work and never establishes global replay policy.

Build the reactor using [the build guide](../../../docs/wasm-build.md), then
select that generated artifact explicitly for a source preview:

```sh
QUIETPROOF_WASM=/path/to/qualified-build/quietproof-build/quietproof.wasm npm run docs:build
npm run docs:preview -- --host 127.0.0.1 --port 4174 --strictPort
```

The build emits a SHA256-named asset under the configured VitePress base. No reactor is
loaded until explicit request creation. A missing, invalid or unsupported asset
fails without a downloadable artifact. Complete source/license/provenance
packaging uses `scripts/build_static.py` per the guide; copying a fixed
`docs/public/wasm/quietproof.wasm` is not production packaging.

Restart the preview after rebuilding so its hashed asset mapping stays current.

For source development only, use `QUIETPROOF_WASM=... npm run docs:dev -- --host
127.0.0.1 --port 4174`. Production CSP checks require the built preview.
In another terminal, from the repository root:

The browser signing tests cover the supported P2WPKH and P2PKH signing profiles. Run them against a built site with Playwright.
