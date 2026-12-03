---
title: Verify a proof
outline: false
---

<script setup>
import ProofInput from '../web/features/verify/ProofInput.vue';
import wasmUrl from 'virtual:quietproof-wasm';
</script>

# Verify a proof

<ClientOnly><ProofInput :wasm-url="wasmUrl" /></ClientOnly>

Start with [request creation](./request) or [generate a proof](./prove). Read the [auditor workflow](./guide/auditor-workflow) and [limits and trust](./limitations).

The [browser guide](./guide/browser-tool#_3-import-and-choose-independent-expectations)
explains the retained expected `.qpr`, metadata inspection, offline verification
and the separate explorer result. Proof metadata never supplies your policy.

Trust the site and browser delivering this verifier. A compromised deployment can replace its computation and displayed results. Read [browser security and hosting](./browser-security) for input controls, privacy and hosting limitations.
