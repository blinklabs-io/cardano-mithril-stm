// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import "fmt"

// AggregateVerificationKey contains the commitment to the registered stake.
// Its contents must be authenticated by the caller.
type AggregateVerificationKey struct {
	root               [32]byte
	leaves, totalStake uint64
}

// ConcatenationProof is an immutable decoded STM concatenation proof.
type ConcatenationProof struct {
	entries  []entry
	indices  []uint64
	siblings [][32]byte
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
	m := r.object(v, "mt_commitment", "total_stake")
	mt := r.object(m["mt_commitment"], "root", "nr_leaves", "hasher")
	k := AggregateVerificationKey{leaves: r.number(mt["nr_leaves"]), totalStake: r.number(m["total_stake"])}
	copy(k.root[:], r.bytes(mt["root"], 32, 32))
	// Merkle verification adds the leaf count to its next power of two in a uint64.
	if mt["hasher"] != nil || k.totalStake == 0 || k.leaves == 0 || k.leaves >= 1<<63 {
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
		wrap := r.object(v, "signature_type", "proof_bytes")
		if r.number(wrap["signature_type"]) != 0 {
			r.fail("unsupported proof type")
		}
		m := r.object(r.nested(wrap["proof_bytes"]), "signature_bytes", "batch_proof_bytes")
		signers, path = m["signature_bytes"], r.nested(m["batch_proof_bytes"])
	} else {
		m := r.object(v, "signatures", "batch_proof")
		signers, path = m["signatures"], m["batch_proof"]
	}
	p := ConcatenationProof{}
	nodes := r.object(path, "indices", "values", "hasher")
	p.indices = r.indices(nodes["indices"], maxSigners)
	if p.indices == nil {
		return nil, r.err
	}
	if nodes["hasher"] != nil {
		r.fail("unexpected hasher")
	}
	for _, v := range r.list(nodes["values"], 0, maxIndices) {
		var h [32]byte
		copy(h[:], r.bytes(v, 32, 32))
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
			e := r.object(r.nested(v), "signature_bytes", "registration_entry_bytes")
			signature = r.nested(e["signature_bytes"])
			party := r.object(r.nested(e["registration_entry_bytes"]), "verification_key_bytes", "stake")
			key, stake = party["verification_key_bytes"], party["stake"]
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
		s := r.object(signature, "sigma", "indexes", "signer_index")
		e := entry{stake: r.number(stake), index: r.number(s["signer_index"]), wins: r.indices(s["indexes"], remaining)}
		remaining -= len(e.wins)
		sigBytes := r.bytes(s["sigma"], 48, 48)
		keyBytes := r.bytes(key, 96, 96)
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
