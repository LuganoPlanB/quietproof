# WASI reactor build

The reactor uses the same pinned Longfellow SDK as the native build:
`d2b0fc515f8663e38c79a28e8900ce8438e0106e`. It creates and inspects canonical requests, inspects proof metadata, and
performs real policy-bound proof verification followed by separate explorer
assessment. It also imports wallet signatures and generates proofs locally in a disposable worker. WASI SDK 34.0 is the qualified toolchain.

For the public workflow, start with the [browser guide](./guide/browser-tool).
This page is for building and operating its static artifact.

## Build the isolated reactor

The qualified build uses Linux x86_64, Python 3.12+, Git, CMake 3.20+, Ninja and
Node 24.22.1/npm. A native C++20 toolchain is additionally needed for the CLI
and public proof fixtures. Keep the shared theme in the sibling `../vite-theme`
location expected by `package.json`.

From the QuietProof repository, prepare **new** dependency checkouts if they
are not already present. Do not overwrite another working checkout:

```sh
git clone https://github.com/dyne/longfellow-zk.git ../longfellow-zk-dyne
git -C ../longfellow-zk-dyne checkout --detach d2b0fc515f8663e38c79a28e8900ce8438e0106e
git clone https://github.com/LuganoPlanB/vite-theme.git ../vite-theme
git -C ../vite-theme checkout --detach a7fde3404a5e2b32bf57b4bcb99337479c5c75b2
```

For existing checkouts, verify those HEADs and clean tracked sources instead.
The builders reject changed dependency revisions or tracked modifications.
The project owner confirmed ownership of the Plan B theme and permission for
its use in this QuietProof deliverable on 2026-10-28; see the
[scoped authorization record](static-release.md#theme-permission). The theme's
package metadata has no license identifier. Existing third-party notices and
licenses remain applicable. Publication requires separate authorization.

Choose a new private build directory, then install the qualified WASI SDK:

```sh
QP_BUILD=$(mktemp -d "${TMPDIR:-/tmp}/quietproof-browser-build.XXXXXX")
python3 scripts/install_wasi.py --destination "$QP_BUILD/wasi-sdk"
python3 scripts/build_wasm.py --sdk-source ../longfellow-zk-dyne \
  --wasi-sdk "$QP_BUILD/wasi-sdk" --work-dir "$QP_BUILD/wasm" --jobs 2
```

`scripts/build-pins.json` pins WASI SDK 34.0's Linux x86_64 archive to SHA256
`b761e3a0721dbae9c09a0059e5fdb2bf917d1b4a8a7b430fb3b5aafb0984b2c4`.
The installer checks the full download before extraction, refuses an existing
destination and records the pin. `--archive FILE` can use an already downloaded
copy with the same required digest. No system installation is changed.

The driver builds and installs Longfellow into a separate WASI prefix, builds
`$QP_BUILD/wasm/quietproof-build/quietproof.wasm`, checks its imports/exports and
writes `build-provenance.json`. It normalizes source/build/toolchain paths for
reproducibility. Available ccache is used. `--wasi-sdk` or `WASI_SDK_PATH` can
select an existing installation (default `/opt/wasi-sdk`); version alone does
not establish the archive digest. Release packaging requires the installer pin
record. Use a fresh work directory when switching compiler installations:
CMake can retain its old compiler, so the driver rejects a mismatched cache.
No native dependency prefix is used for the reactor.

The published site requires a reactor that can generate and verify proofs. The packaging tools check the compiled capability.

## Build and preview the complete static artifact

From the same repository and shell, with a clean reviewed checkout:

```sh
npm ci
npm run test:site
python3 scripts/build_static.py --sdk-source ../longfellow-zk-dyne \
  --cross-work "$QP_BUILD/wasm" --base /
npm run docs:preview -- --host 127.0.0.1 --port 4178 --strictPort
```

Open `http://127.0.0.1:4178/guide/browser-tool`, `/request`, `/prove` and `/verify`. Stop the
owned preview with Ctrl-C before rebuilding, then restart it. For a subpath,
use `--base /quietproof/`, preview with `DOCS_BASE=/quietproof/` and open
`http://127.0.0.1:4178/quietproof/request`. Keep the trailing slash. Supported base
paths contain simple alphanumeric, underscore or hyphen segments.

The output is `docs/.vitepress/dist`: HTML/CSS/JS, SHA256-named WASM, fonts,
`asset-manifest.json`, `build-provenance.json`, `SOURCE-NOTICE.txt`, dependency
licenses and corresponding source archives/manifests. Serve this entire
directory from a static HTTP(S) host with clean-URL `.html` routing. Production
needs no Node runtime, RPC, wallet, prover or secret. Node is a build/local
preview dependency. Publishing/deploying is a separate authorized operation;
this command only prepares local files.

The packaging driver verifies the pinned clean SDK/theme and matched reactor
source digest. It rejects dirty tracked application sources by default. For
an explicitly local review build, add `--allow-dirty`; add each new, untracked
deliverable with `--source-addition relative/path` so its actual bytes are also
in the source archive. Such output is labeled `dirtyReviewBuild: true`, not a
clean release. Never add private files or local coordination plans.

For source editing without distribution packaging, the production renderer
also works directly, but **requires** the selected reactor:

```sh
QUIETPROOF_WASM="$QP_BUILD/wasm/quietproof-build/quietproof.wasm" \
  DOCS_BASE=/ npm run docs:build
```

That direct command does not add the packaging driver's source/license and
asset manifests. Use `build_static.py` again before artifact qualification or
distribution. A bare production `npm run docs:build` fails rather than silently
shipping an absent/stale reactor. Source development can use
`QUIETPROOF_WASM=... npm run docs:dev -- --host 127.0.0.1`; production CSP checks
apply to the built preview, not the development server.

The WASM filename contains its full SHA256; the loader checks those bytes before
worker initialization and rejects stale substitutions. It also checks ABI and
capabilities independently. Serve `.wasm` as `application/wasm` and modules as
JavaScript; bounded byte fetching also handles generic WASM MIME. Replace a
deployment's matching HTML/JS/WASM together and retain the prior complete
artifact for rollback. Hashes detect stale bytes, not a malicious deployment
that replaces the loader itself. See [hosting/CSP limits](./browser-security).

CI runs `.github/workflows/test.yml` with two compiler jobs and explicit
`--mode smoke`. It runs native RPC ON/OFF checks excluding the `proof-heavy`
label, 15 non-proof WASM/browser checks (the two proof-dependent tests are
explicitly excluded), unit/site/packaging tests and focused Chromium/WebKit
root/subpath hosting/security checks, plus build contracts. It neither builds
proof-only native targets nor runs provider proof verification, reproducibility,
the exhaustive browser matrix or resource benchmarks.

The **Full qualification** workflow runs those expensive gates weekly on Sunday
at 03:17 UTC, or from its **Run workflow** button. It calls `test.yml` with
`mode: full`, as do manual Linux releases. Both the full workflow and local
`qualify_static.py` default preserve the full gate selection.

`qualification.json` records the selected mode, actual executed counts and
`not_run_by_selected_mode` entries. Successful artifact provenance records the
same scope; a direct `build_static.py` build records qualification as `not_run`.
Pages consumes the smoke-checked artifact, not a full-browser-qualified release.
Keep separate successful full local evidence for the reviewed source, WASM,
worker and environment identities before a release. Smoke success does not
clear a previous full-suite failure. Neither mode establishes production-origin
CORS/headers.

After configuring native RPC ON/OFF builds, run the full local release gate:

```sh
python3 scripts/qualify_static.py --sdk-source ../longfellow-zk-dyne \
  --cross-work "$QP_BUILD/wasm" --native-on build-native-on \
  --native-off build-native-off --evidence "$QP_BUILD/qualification" --base / --mode full
```

Omitting `--mode` preserves the full local default. To reproduce CI's selected
scope, use the same command with `--mode smoke` and a different new evidence
directory. Full mode additionally executes the exhaustive Chromium/WebKit web
suite (48 named tests in the recorded baseline, including 24 real positive
matrix scenarios and ten negative scenarios) and four resource profiles.
These are not run in smoke mode; actual counts are retained in each report.

The evidence directory must be new. Install both required Playwright engines
first with `npx playwright install chromium webkit` (host libraries must also
be available). Full qualification is expensive: real native/browser proving
and recovery checks are serial. The one-hour direct-reactor/provider fixtures
run before the longer 24-hour UI matrix. Preserve old fixtures before any
regeneration. Retain original failure logs, generation times, source/artifact/
environment digests and named executed-test counts; a filtered smoke is not
full qualification.


## Reactor operations

The browser reads canonical v4 requests and proof envelopes, derives wallet signing instructions, generates a proof locally and verifies it against the retained request. Wallet and node credentials stay outside the worker. [Request and proof workflow](./guide/browser-tool).
