# cardano-mithril
Go library for Mithril on Cardano

## Supported encodings

`DecodeAggregateVerificationKey` and `DecodeConcatenationProof` accept the serde JSON objects and version 1 CBOR envelopes emitted by `mithril-stm` 0.13.0 for concatenation proofs. Decode any transport hex before calling them. Unsupported versions, legacy binary encodings, and other proof types return errors that wrap `ErrEncoding`. Callers can check for these errors with `errors.Is(err, mithril.ErrEncoding)`.

Each input is limited to 1 MiB, with up to 4,096 signers, 65,536 claimed lottery indices and 65,536 Merkle siblings. The decoder requires exact field names, unsigned integers, strictly increasing membership indices, and compressed subgroup points other than infinity. It rejects duplicate or extra fields, trailing data and CBOR tags. The key and proof types keep their validated fields private.
