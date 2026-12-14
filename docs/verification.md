# Verification guide

## Supported encodings

`DecodeAggregateVerificationKey` and `DecodeConcatenationProof` accept the serde JSON objects and version 1 CBOR envelopes emitted by `mithril-stm` 0.14.4 for concatenation proofs. Decode any transport hex before calling them. Unsupported versions, legacy binary encodings, and other proof types return errors that wrap `ErrEncoding`. Callers can check for these errors with `errors.Is(err, mithril.ErrEncoding)`.

The reference tests use `num-integer-backend` with and without the Rust `snark` feature. With that feature enabled, a signer can include `snark_signature` in a concatenation proof. Go checks the fields and lengths of this metadata and discards it. `Verify` authenticates only the concatenation proof. It does not verify the optional Schnorr signature or support SNARK proofs.

Each input is limited to 1 MiB, with up to 4,096 signers, 65,536 claimed lottery indices and 65,536 Merkle siblings. The decoder requires exact field names, unsigned integers, strictly increasing membership indices, and compressed subgroup points other than infinity. It rejects duplicate or extra fields, trailing data and CBOR tags. The key and proof types keep their validated fields private.

## Verifying a signature

Authenticate the aggregate verification key and the protocol parameters from your trust anchor before calling `Verify`. Pass the exact message bytes signed by Mithril. The library appends the Merkle root internally.

`K` is the quorum, the minimum number of distinct winning draws required across all signers. `M` is the number of available draws per signer. `PhiF` sets the probability of winning a single draw for a signer holding all the registered stake. The verifier requires `1 <= K <= M` and `0 < PhiF <= 1`.

```go
import "github.com/blinklabs-io/cardano-mithril-stm"

func verifyProof(message, keyBytes, proofBytes []byte, quorum, drawsPerSigner uint64, phiF float64) error {
	key, err := mithril.DecodeAggregateVerificationKey(keyBytes)
	if err != nil {
		return err
	}
	proof, err := mithril.DecodeConcatenationProof(proofBytes)
	if err != nil {
		return err
	}
	params := mithril.Parameters{K: quorum, M: drawsPerSigner, PhiF: phiF}
	return mithril.Verify(message, key, params, proof)
}
```

The verification profile uses the num-integer lottery and 64-bit signer indices. The pure-Go backend uses gnark-crypto. Messages have a 1 MiB limit. For deterministic results the Go verifier computes the binary64 logarithm with 256-bit intermediate precision. It checks membership and the aggregate signature before evaluating the lottery. The Go profile also requires lottery indices below `M` and signer indices to match membership positions, rejects positions outside the registry, stakes above the registered total, unused Merkle siblings and identity aggregate points. It does not authenticate a certificate chain or interpret the message.

## Work accounting

Use the same `Verifier{Charge: hook}` for both decode calls and `Verify` to meter a complete operation. A nil hook disables accounting. Each callback receives a kind and a count before the associated work starts. Returning an error stops the call. The returned error matches both `ErrBudget` and the caller's error with `errors.Is`. The caller owns the prices, running total and budget. The package functions use a zero-value verifier.

| Stage | Charges in execution order |
| --- | --- |
| Decode | `InputBytes` once after the outer size check. CBOR adds `NestedCBORBytes` for each embedded document. For each signer, its CBOR documents are charged before `DecodePoint` for its signature and then its key. |
| Quorum and membership | `IndexVisit` per claimed index. `MembershipHash` per leaf, implicit empty sibling or parent hash. |
| Aggregate signature | `MessageBytes` for the message plus root. `AggregateSigner` for all contributing signers in one call, then one `Pairing` for the aggregate check. |
| Lottery | `PrepareLottery` once after the aggregate signature check succeeds. Each draw reached during lottery evaluation incurs `IndexVisit` and `LotteryDraw`. For a nontrivial lottery, `MessageBytes` counts the full hashed draw input, followed by one `TaylorWordSquares` charge per comparison step. |

A Taylor step counts the square of the number of 64-bit words in the largest tracked numerator or denominator. The same encoded input follows the same trace on both BLS backends. JSON and CBOR can have different decoding costs. The checked-in trace digests cover every accepted and rejected reference case.
