// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import "fmt"

// AggregateVerificationKey contains the commitment to the registered stake.
// Its contents must be authenticated by the caller.
type AggregateVerificationKey struct {
	root               [merkleHashSize]byte
	leaves, totalStake uint64
}

// ConcatenationProof is an immutable decoded STM concatenation proof.
type ConcatenationProof struct {
	entries  []entry
	indices  []uint64
	siblings [][merkleHashSize]byte
}
type entry struct {
	index, stake uint64
	wins         []uint64
	sigma        signaturePoint
	key          keyPoint
}

// DecodeAggregateVerificationKey accepts serde JSON or version 1 CBOR.
func DecodeAggregateVerificationKey(data []byte) (*AggregateVerificationKey, error) {
	return Verifier{}.DecodeAggregateVerificationKey(data)
}

// DecodeAggregateVerificationKey applies this verifier's work hook while decoding.
func (ver Verifier) DecodeAggregateVerificationKey(data []byte) (*AggregateVerificationKey, error) {
	v, _, err := ver.decodeDocument(data)
	if err != nil {
		return nil, err
	}
	r := reader{ver: ver}
	key := r.readAggregateKey(v)
	mt := r.readCommitment(key.mtCommitment)
	k := AggregateVerificationKey{leaves: r.number(mt.nrLeaves), totalStake: r.number(key.totalStake)}
	copy(k.root[:], r.bytes(mt.root, merkleHashSize, merkleHashSize))
	// Merkle verification adds the leaf count to its next power of two in a uint64.
	if mt.hasher != nil || k.totalStake == 0 || k.leaves == 0 || k.leaves >= 1<<63 {
		r.fail("invalid stake commitment")
	}
	if r.err != nil {
		return nil, r.err
	}
	return &k, nil
}

// DecodeConcatenationProof accepts serde JSON or the version 1 CBOR aggregate
// signature envelope. Only the concatenation proof type is supported.
func DecodeConcatenationProof(data []byte) (*ConcatenationProof, error) {
	return Verifier{}.DecodeConcatenationProof(data)
}

// DecodeConcatenationProof applies this verifier's work hook while decoding.
func (ver Verifier) DecodeConcatenationProof(data []byte) (*ConcatenationProof, error) {
	v, binary, err := ver.decodeDocument(data)
	if err != nil {
		return nil, err
	}
	r := reader{ver: ver}
	var signers, path any
	if binary {
		envelope := r.readSignatureEnvelope(v)
		if r.number(envelope.signatureType) != concatenationProofType {
			r.fail("unsupported proof type")
		}
		proof := r.readProofEnvelope(r.nested(envelope.proofBytes))
		signers, path = proof.signatureBytes, r.nested(proof.batchProofBytes)
	} else {
		proof := r.readJSONProof(v)
		signers, path = proof.signatures, proof.batchProof
	}
	p := ConcatenationProof{}
	nodes := r.readBatchProof(path)
	p.indices = r.indices(nodes.indices, maxSigners)
	if p.indices == nil {
		return nil, r.err
	}
	if nodes.hasher != nil {
		r.fail("unexpected hasher")
	}
	for _, v := range r.list(nodes.values, 0, maxIndices) {
		var h [merkleHashSize]byte
		copy(h[:], r.bytes(v, merkleHashSize, merkleHashSize))
		p.siblings = append(p.siblings, h)
	}
	entries := r.list(signers, 1, maxSigners)
	if len(entries) != len(p.indices) {
		r.fail("signer and membership counts differ")
	}
	remaining := maxIndices
	for i, v := range entries {
		if r.err != nil {
			return nil, r.err
		}
		var signature, key, stake any
		if binary {
			signer := r.readSignerEnvelope(r.nested(v))
			signature = r.nested(signer.signatureBytes)
			party := r.readRegistration(r.nested(signer.registrationEntryBytes))
			key, stake = party.verificationKeyBytes, party.stake
		} else {
			pair := r.list(v, 2, 2)
			if pair == nil {
				return nil, r.err
			}
			signature = pair[0]
			party := r.list(pair[1], 2, 2)
			if party == nil {
				return nil, r.err
			}
			key, stake = party[0], party[1]
		}
		s := r.readSignature(signature)
		if s.snarkSignature != nil {
			r.checkSnarkMetadata(s.snarkSignature)
		}
		e := entry{stake: r.number(stake), index: r.number(s.signerIndex), wins: r.indices(s.indexes, remaining)}
		remaining -= len(e.wins)
		sigBytes := r.bytes(s.sigma, signatureSize, signatureSize)
		keyBytes := r.bytes(key, verificationKeySize, verificationKeySize)
		if r.err != nil {
			return nil, r.err
		}
		if e.index != p.indices[i] || (i > 0 && e.index <= p.indices[i-1]) {
			return nil, fmt.Errorf("%w: inconsistent membership indices", ErrEncoding)
		}
		if err := ver.charge(DecodePoint, 1); err != nil {
			return nil, err
		}
		if err := e.sigma.decode(sigBytes); err != nil {
			return nil, fmt.Errorf("%w: signer %d signature: %v", ErrEncoding, i, err)
		}
		if err := ver.charge(DecodePoint, 1); err != nil {
			return nil, err
		}
		if err := e.key.decode(keyBytes); err != nil {
			return nil, fmt.Errorf("%w: signer %d key: %v", ErrEncoding, i, err)
		}
		p.entries = append(p.entries, e)
	}
	if r.err != nil {
		return nil, r.err
	}
	return &p, nil
}

// Concatenation retains the signer's optional SNARK signature. Check its
// encoding and discard it. Only BLS signatures and draws enter verification.
func (r *reader) checkSnarkMetadata(v any) {
	meta := r.readSnarkSignature(v)
	r.number(meta.snarkSignerIndex)
	for _, index := range r.list(meta.indices, 0, maxIndices) {
		r.number(index)
		if r.err != nil {
			return
		}
	}
	sig := r.readSchnorrSignature(meta.schnorrSignature)
	r.bytes(sig.commitmentPoint, schnorrComponentSize, schnorrComponentSize)
	r.bytes(sig.response, schnorrComponentSize, schnorrComponentSize)
	r.bytes(sig.challenge, schnorrComponentSize, schnorrComponentSize)
}
