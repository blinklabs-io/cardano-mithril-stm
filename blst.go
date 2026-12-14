//go:build cgo && mithril_blst

// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"errors"

	blst "github.com/supranational/blst/bindings/go"
)

type (
	signaturePoint struct{ affine blst.P1Affine }
	keyPoint       struct{ affine blst.P2Affine }
)

func (p *signaturePoint) decode(b []byte) error {
	if p.affine.Uncompress(b) == nil || !p.affine.SigValidate(true) {
		return errors.New("invalid compressed G1 signature")
	}
	return nil
}

func (p *keyPoint) decode(b []byte) error {
	if p.affine.Uncompress(b) == nil || !p.affine.KeyValidate() {
		return errors.New("invalid compressed G2 verification key")
	}
	return nil
}

func (p *signaturePoint) Bytes() [signatureSize]byte {
	return [signatureSize]byte(p.affine.Compress())
}

func (p *keyPoint) Bytes() [verificationKeySize]byte {
	return [verificationKeySize]byte(p.affine.Compress())
}

func aggregate(entries []entry, weights [][16]byte) (signaturePoint, keyPoint, error) {
	// Mithril uses the original key and signature directly when a single signer supplies the proof.
	if len(entries) == 1 {
		return entries[0].sigma, entries[0].key, nil
	}
	keys := make(blst.P2Affines, len(entries))
	sigs := make(blst.P1Affines, len(entries))
	scalars := make([]byte, 0, 16*len(entries))
	for i := range entries {
		keys[i] = entries[i].key.affine
		sigs[i] = entries[i].sigma.affine
		scalars = append(scalars, weights[i][:]...)
	}
	// Both weighted sums read one little-endian 128-bit coefficient per signer from the same buffer.
	return signaturePoint{*sigs.Mult(scalars, 128).ToAffine()}, keyPoint{*keys.Mult(scalars, 128).ToAffine()}, nil
}

func checkPairing(sig signaturePoint, key keyPoint, msg []byte) bool {
	// SigValidate checks the signature subgroup and rejects infinity before Verify validates the key and checks the pairing.
	return sig.affine.SigValidate(true) && sig.affine.Verify(false, &key.affine, true, msg, nil)
}
