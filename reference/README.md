# Mithril reference vectors and Go wire definitions

Run `make generate` from the repository root on Apple Silicon to regenerate `testdata/compatibility.json` and `wire_generated.go`. The target pins the width of Rust's signer index and the platform used by its floating-point logarithm. Go builds use the checked-in files and do not need Rust.

When upgrading `mithril-stm`, update the pin in `reference/Cargo.toml` and refresh `reference/Cargo.lock`. Run `make generate` and review both diffs. CI repeats the command and checks that both files are up to date.

The generator runs the published `mithril-stm` 0.14.4 crate twice. The first build uses only `num-integer-backend`. The second adds `snark` and repeats the single-signer case with the same stake, message and BLS key. The resulting concatenation proof includes `snark_signature`. Rust normally uses fresh randomness for Schnorr signatures. To keep the fixture reproducible the generator signs the same commitment and message with a seeded RNG and verifies the signature in Rust before aggregation.

The generator compares the serde JSON and version 1 CBOR representations and derives Go constants and field readers from both builds. Only `snark_signature` is optional. Unexpected field counts stop generation so we can decide how to handle changes in `decode.go`. The Go decoder still checks values and enforces limits.

Each record contains the exact message bytes, parameters, a serde JSON key and proof, and the hex representation of the same objects' versioned CBOR bytes.

`valid` records whether the Rust verifier accepted the proof. For accepted proofs, `aggregation` contains `coefficients`, `key`, and `signature`. A single-signer proof has an empty `coefficients` array because it skips weighting. For rejected proofs, `aggregation` is `null`.

The seed, stake amounts, initial message draw and expected weighted signature for the two-signer case come from the [IBC signer-weight regression](https://github.com/cardano-foundation/cardano-ibc-incubator/pull/1277). The intermediate 16-byte coefficients are BLAKE2b digests interpreted as little-endian scalars. The generator computes the weighted points separately with Rust blst.
