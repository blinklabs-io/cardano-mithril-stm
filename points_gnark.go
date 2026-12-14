//go:build !cgo || !mithril_blst

// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"errors"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

type (
	signaturePoint struct{ curve.G1Affine }
	keyPoint       struct{ curve.G2Affine }
)

func (p *signaturePoint) decode(b []byte) error {
	if _, err := p.SetBytes(b); err != nil {
		return err
	}
	if p.IsInfinity() {
		return errors.New("point at infinity")
	}
	return nil
}

func (p *keyPoint) decode(b []byte) error {
	if _, err := p.SetBytes(b); err != nil {
		return err
	}
	if p.IsInfinity() {
		return errors.New("point at infinity")
	}
	return nil
}
