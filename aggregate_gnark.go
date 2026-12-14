//go:build !cgo || !mithril_blst

// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"errors"
	"slices"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func aggregate(entries []entry, weights [][16]byte) (signaturePoint, keyPoint, error) {
	if len(entries) == 1 {
		return entries[0].sigma, entries[0].key, nil
	}
	if len(weights) != len(entries) {
		return signaturePoint{}, keyPoint{}, errors.New("signer and coefficient counts differ")
	}
	scalars := make([]fr.Element, len(entries))
	keys := make([]curve.G2Affine, len(entries))
	sigs := make([]curve.G1Affine, len(entries))
	for i, e := range entries {
		// Reverse the little-endian Mithril coefficient for gnark's big-endian scalar decoder.
		scalar := weights[i]
		slices.Reverse(scalar[:])
		scalars[i].SetBytes(scalar[:])
		keys[i] = e.key.G2Affine
		sigs[i] = e.sigma.G1Affine
	}
	var sig signaturePoint
	var key keyPoint
	conf := ecc.MultiExpConfig{NbTasks: 1}
	// Weight each signature and its verification key by the same scalar so the two sums verify together.
	if _, err := sig.MultiExp(sigs, scalars, conf); err != nil {
		return sig, key, err
	}
	_, err := key.MultiExp(keys, scalars, conf)
	return sig, key, err
}

func checkPairing(sig signaturePoint, key keyPoint, msg []byte) bool {
	if sig.IsInfinity() || key.IsInfinity() {
		return false
	}
	// Mithril uses an empty domain separation tag when hashing the signed message to G1.
	h, err := curve.HashToG1(msg, nil)
	if err != nil {
		return false
	}
	_, _, _, g := curve.Generators()
	var neg curve.G1Affine
	// Negating the signature lets the pairing product test e(sig, g) = e(H(msg), key).
	neg.Neg(&sig.G1Affine)
	ok, err := curve.PairingCheck([]curve.G1Affine{neg, h}, []curve.G2Affine{g, key.G2Affine})
	return err == nil && ok
}
