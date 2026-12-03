---
title: Create a request
outline: false
---

<script setup>
import RequestForm from '../web/features/request/RequestForm.vue';
import wasmUrl from 'virtual:quietproof-wasm';
</script>

# Create a request

<ClientOnly><RequestForm :wasm-url="wasmUrl" /></ClientOnly>

Keep the original request. The signer can [generate a proof](./prove) from a copy and their wallet signature. When they return the public .qpf, [verify the proof](./verify) with your retained .qpr.

See the [auditor workflow](./guide/auditor-workflow) and [limits and trust](./limitations)
before relying on a proof.

Trust the site and browser delivering this tool. A compromised deployment can replace its verifier and results. Read [browser security and hosting](./browser-security) for input controls, privacy and hosting limitations.
