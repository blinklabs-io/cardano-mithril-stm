// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"

	"golang.org/x/crypto/blake2b"
)

// Parameters are authenticated by the caller together with the aggregate key.
type Parameters struct {
	K, M uint64
	PhiF float64
}

// ErrInvalidProof identifies a failed cryptographic or protocol check.
var ErrInvalidProof = errors.New("invalid Mithril proof")

// Verify checks a concatenation proof against the exact message bytes.
// The caller supplies the trusted aggregate key and parameters.
func Verify(message []byte, key *AggregateVerificationKey, params Parameters, proof *ConcatenationProof) error {
	if key == nil || key.leaves == 0 || proof == nil || len(proof.entries) == 0 {
		return fmt.Errorf("%w: missing key or proof", ErrInvalidProof)
	}
	if len(message) > MaxEncodedBytes || params.K == 0 || params.K > params.M || !(params.PhiF > 0 && params.PhiF <= 1) {
		return fmt.Errorf("%w: unsupported message or parameters", ErrInvalidProof)
	}
	seen := map[uint64]struct{}{}
	for _, e := range proof.entries {
		if e.index >= key.leaves || e.stake > key.totalStake {
			return fmt.Errorf("%w: registration outside commitment", ErrInvalidProof)
		}
		for _, i := range e.wins {
			if i >= params.M {
				return fmt.Errorf("%w: lottery index out of range", ErrInvalidProof)
			}
			if _, ok := seen[i]; ok {
				return fmt.Errorf("%w: repeated lottery index", ErrInvalidProof)
			}
			seen[i] = struct{}{}
		}
	}
	if uint64(len(seen)) < params.K {
		return fmt.Errorf("%w: insufficient quorum", ErrInvalidProof)
	}
	if !membership(key, proof) {
		return fmt.Errorf("%w: membership", ErrInvalidProof)
	}
	// Signers append the registry's Merkle root to bind the message to that stake distribution.
	signed := make([]byte, 0, len(message)+32)
	signed = append(signed, message...)
	signed = append(signed, key.root[:]...)
	weights, err := coefficients(proof.entries)
	if err != nil {
		return fmt.Errorf("%w: signer coefficients: %v", ErrInvalidProof, err)
	}
	sig, vk, err := aggregate(proof.entries, weights)
	if err != nil {
		return fmt.Errorf("%w: aggregate: %v", ErrInvalidProof, err)
	}
	if !checkPairing(sig, vk, signed) {
		return fmt.Errorf("%w: aggregate signature", ErrInvalidProof)
	}
	alwaysWins := math.Abs(1-params.PhiF) < 0x1p-52
	if alwaysWins {
		return nil
	}
	logPhi := logOneMinusPhi(params.PhiF)
	for _, e := range proof.entries {
		x := lotteryArgument(logPhi, e.stake, key.totalStake)
		sigBytes := e.sigma.Bytes()
		for _, i := range e.wins {
			h, err := blake2b.New512(nil)
			if err != nil {
				return fmt.Errorf("%w: lottery hash: %v", ErrInvalidProof, err)
			}
			h.Write([]byte("map"))
			h.Write(signed)
			h.Write(binary.LittleEndian.AppendUint64(nil, i))
			h.Write(sigBytes[:])
			if !wins(h.Sum(nil), x) {
				return fmt.Errorf("%w: lottery", ErrInvalidProof)
			}
		}
	}
	return nil
}

func coefficients(entries []entry) ([][16]byte, error) {
	if len(entries) == 1 {
		return nil, nil
	}
	h, err := blake2b.New(16, nil)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		b := entries[i].sigma.Bytes()
		h.Write(b[:])
	}
	// Each coefficient hashes the same ordered signatures followed by the signer's position in the proof.
	prefix, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return nil, err
	}
	result := make([][16]byte, len(entries))
	for i := range entries {
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(prefix); err != nil {
			return nil, err
		}
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(i)))
		copy(result[i][:], h.Sum(nil))
	}
	return result, nil
}

type branchNode struct {
	index uint64
	hash  [32]byte
}

func membership(key *AggregateVerificationKey, proof *ConcatenationProof) bool {
	first := uint64(1)<<bits.Len64(key.leaves-1) - 1
	// Rust uses checked_add before the subtraction, including on 64-bit targets.
	if key.leaves == 1<<63 {
		return false
	}
	nodes := make([]branchNode, len(proof.entries))
	for i, e := range proof.entries {
		// Each leaf commits to the signer's compressed G2 key and big-endian stake.
		var leaf [104]byte
		pk := e.key.Bytes()
		copy(leaf[:], pk[:])
		binary.BigEndian.PutUint64(leaf[96:], e.stake)
		nodes[i] = branchNode{first + e.index, blake2b.Sum256(leaf[:])}
	}
	total := first + key.leaves
	siblings := proof.siblings
	for len(nodes) > 0 && nodes[0].index != 0 {
		parents := nodes[:0]
		for i := 0; i < len(nodes); i++ {
			n := nodes[i]
			var left, right [32]byte
			if n.index%2 == 0 {
				if len(siblings) == 0 {
					return false
				}
				left, right = siblings[0], n.hash
				siblings = siblings[1:]
			} else {
				left = n.hash
				switch {
				case i+1 < len(nodes) && nodes[i+1].index == n.index+1:
					i++
					right = nodes[i].hash
				case n.index+1 >= total:
					// Mithril represents a missing right sibling with the hash of a single zero byte.
					right = blake2b.Sum256([]byte{0})
				default:
					if len(siblings) == 0 {
						return false
					}
					right = siblings[0]
					siblings = siblings[1:]
				}
			}
			var pair [64]byte
			copy(pair[:32], left[:])
			copy(pair[32:], right[:])
			parents = append(parents, branchNode{(n.index - 1) / 2, blake2b.Sum256(pair[:])})
		}
		nodes = parents
	}
	return len(nodes) == 1 && nodes[0].hash == key.root && len(siblings) == 0
}
