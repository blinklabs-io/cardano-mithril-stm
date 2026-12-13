// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
)

func TestRustVerification(t *testing.T) {
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			for _, wire := range []struct{ key, proof []byte }{{v.Key, v.Proof}, {unhex(t, v.KeyV1), unhex(t, v.ProofV1)}} {
				key, err := DecodeAggregateVerificationKey(wire.key)
				if err != nil {
					t.Fatal(err)
				}
				proof, err := DecodeConcatenationProof(wire.proof)
				if err != nil {
					t.Fatal(err)
				}
				err = Verify(unhex(t, v.Message), key, Parameters(v.Params), proof)
				if (err == nil) != v.Valid || (err != nil && !errors.Is(err, ErrInvalidProof)) {
					t.Fatalf("Verify: %v (Rust valid=%v)", err, v.Valid)
				}
				if v.Aggregation == nil {
					continue
				}
				weights, err := coefficients(proof.entries)
				if err != nil {
					t.Fatal(err)
				}
				raw := []string{}
				for _, w := range weights {
					raw = append(raw, hex.EncodeToString(w[:]))
				}
				sig, vk, err := aggregate(proof.entries, weights)
				if err != nil {
					t.Fatal(err)
				}
				s, k := sig.Bytes(), vk.Bytes()
				if !reflect.DeepEqual(raw, v.Aggregation.Coefficients) || hex.EncodeToString(s[:]) != v.Aggregation.Signature || hex.EncodeToString(k[:]) != v.Aggregation.Key {
					t.Fatal("aggregation differs from Rust")
				}
			}
		})
	}
}

func TestVerificationRequiresAuthenticatedInputs(t *testing.T) {
	v := vectors(t)[0]
	k, err := DecodeAggregateVerificationKey(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeConcatenationProof(v.Proof)
	if err != nil {
		t.Fatal(err)
	}
	for _, params := range []Parameters{{}, {K: 2, M: 1, PhiF: 0.5}, {K: 1, M: 2, PhiF: 1.1}} {
		if !errors.Is(Verify(nil, k, params, p), ErrInvalidProof) {
			t.Fatal("accepted invalid parameters")
		}
	}
	if Verify(nil, &AggregateVerificationKey{}, Parameters(v.Params), p) == nil || Verify(nil, k, Parameters(v.Params), &ConcatenationProof{}) == nil {
		t.Fatal("accepted uninitialized input")
	}
}

func TestStricterProfile(t *testing.T) {
	v := vectors(t)[0]
	for _, tc := range []struct {
		name  string
		alter func(*AggregateVerificationKey, *ConcatenationProof)
	}{
		{"unused sibling", func(_ *AggregateVerificationKey, p *ConcatenationProof) { p.siblings = append(p.siblings, [32]byte{}) }},
		{"stake above total", func(k *AggregateVerificationKey, p *ConcatenationProof) { p.entries[0].stake = k.totalStake + 1 }},
		{"index equal to m", func(_ *AggregateVerificationKey, p *ConcatenationProof) { p.entries[0].wins[0] = v.Params.M }},
		{"outside registry", func(k *AggregateVerificationKey, p *ConcatenationProof) { p.entries[0].index = k.leaves }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := DecodeAggregateVerificationKey(v.Key)
			if err != nil {
				t.Fatal(err)
			}
			p, err := DecodeConcatenationProof(v.Proof)
			if err != nil {
				t.Fatal(err)
			}
			tc.alter(k, p)
			if !errors.Is(Verify(unhex(t, v.Message), k, Parameters(v.Params), p), ErrInvalidProof) {
				t.Fatal("accepted")
			}
		})
	}
}
