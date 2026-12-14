<h1 align="center">
  <img src="./.github/assets/cardano-mithril-stm-logo.svg" alt="cardano-mithril-stm" width="640">
</h1>

<div align="center">
  <sub>Mascot adapted from Renee French’s <a href="https://go.dev/blog/gopher">Go Gopher</a> (<a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>).</sub>
  <br>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/blinklabs-io/cardano-mithril-stm?label=code" alt="Code licensed under Apache 2.0"></a>
</div>

This repository implements the verification side of Rust’s `mithril-stm` in Go. Given a message, a trusted aggregate verification key, and protocol parameters, it checks that the signers belong to the registered stake distribution, won enough distinct lottery draws to reach quorum, and signed the message. It accepts Mithril concatenation proofs in JSON and version 1 CBOR. The tests use `mithril-stm` 0.14.4 with and without the `snark` feature. Go accepts optional `snark_signature` metadata on individual signatures but does not verify SNARK proofs.

Mithril uses the minimal-signature-size variant of BLS12-381. Signatures are 48-byte compressed G1 points, and signer verification keys are 96-byte compressed G2 points. For a multisigner proof, Mithril derives a 128-bit coefficient for each signer from the ordered signatures and applies it to both the signature and its key before checking the pairing. The default `gnark-crypto` backend works with or without cgo. To use `blst`, build with `CGO_ENABLED=1` and `-tags=mithril_blst`. Both backends expose the same optional hook for metering verification work. [blst variant documentation](https://github.com/supranational/blst/blob/v0.3.17/bindings/go/README.md#usage)

Choose the backend that fits your build. A Cosmos chain that builds its validator binary with `CGO_ENABLED=0` can use `gnark-crypto` without adding a C toolchain. A chain that already uses `blst` through cgo can select that backend and call the same [Go verification API](docs/verification.md).
