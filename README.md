# cardano-mithril
Go library for Mithril on Cardano

## Supported encodings

`DecodeAggregateVerificationKey` and `DecodeConcatenationProof` accept the serde JSON objects and version 1 CBOR envelopes emitted by `mithril-stm` 0.13.0 for concatenation proofs. Decode any transport hex before calling them. Unsupported versions, legacy binary encodings, and other proof types return errors that wrap `ErrEncoding`. Callers can check for these errors with `errors.Is(err, mithril.ErrEncoding)`.

Each input is limited to 1 MiB, with up to 4,096 signers, 65,536 claimed lottery indices and 65,536 Merkle siblings. The decoder requires exact field names, unsigned integers, strictly increasing membership indices, and compressed subgroup points other than infinity. It rejects duplicate or extra fields, trailing data and CBOR tags. The key and proof types keep their validated fields private.

## Verifying a signature

Authenticate the aggregate verification key and the protocol parameters from your trust anchor before calling `Verify`. Pass the exact message bytes signed by Mithril. The library appends the Merkle root internally.

```go
key, err := mithril.DecodeAggregateVerificationKey(keyBytes)
if err != nil {
    return err
}
proof, err := mithril.DecodeConcatenationProof(proofBytes)
if err != nil {
    return err
}
return mithril.Verify(message, key, params, proof)
```

The verification profile uses the 0.13.0 concatenation proof with the num-integer lottery and 64-bit signer indices. The pure-Go backend uses gnark-crypto. Messages have a 1 MiB limit. The caller supplies a positive quorum no larger than the number of lottery draws and a finite `PhiF` in (0, 1]. For deterministic results the Go verifier computes the binary64 logarithm with 256-bit intermediate precision. It checks membership and the aggregate signature before evaluating the lottery. The Go profile also requires lottery indices below `M` and signer indices to match membership positions, rejects positions outside the registry, stakes above the registered total, unused Merkle siblings and identity aggregate points. It does not authenticate a certificate chain or interpret the message.
