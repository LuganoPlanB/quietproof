---
title: What the proof checks
---

This specification defines how the proof binds a wallet signature to a request and which inputs the verifier sees.
Use the [native signature workflow](/guide/signature-possession) for commands
and the [measured resource limits](/performance#proof-size-and-verification-time)
for the qualified host and retained observations. Qualification has an explicit
integrated-attack coverage gap; this is not an external cryptographic audit.

<!--@include: ../../spec/quietproof-signature-v1.md-->
