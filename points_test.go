// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"encoding/hex"
	"testing"
)

// Both backends must validate canonical compressed coordinates and subgroup
// membership before a decoded point is retained by a proof.
func TestPointAcceptance(t *testing.T) {
	modulus, err := hex.DecodeString("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		size   int
		decode func([]byte) error
	}{
		{"G1", 48, new(signaturePoint).decode}, {"G2", 96, new(keyPoint).decode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			infinity := make([]byte, tc.size)
			infinity[0] = 0xc0
			noncanonical := make([]byte, tc.size)
			copy(noncanonical, modulus)
			noncanonical[0] |= 0x80
			for _, b := range [][]byte{infinity, noncanonical, make([]byte, tc.size)} {
				if err := tc.decode(b); err == nil {
					t.Fatal("accepted invalid compressed point")
				}
			}
		})
	}
	// (0,2) lies on G1's curve but has order three.
	torsion := make([]byte, 48)
	torsion[0] = 0x80
	if err := new(signaturePoint).decode(torsion); err == nil {
		t.Fatal("accepted G1 point outside the prime-order subgroup")
	}
	// The deserialization_fails_not_in_G2 reference vector is on the twist but outside the prime-order subgroup.
	g2, err := hex.DecodeString("8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if err := new(keyPoint).decode(g2); err == nil {
		t.Fatal("accepted G2 point outside the prime-order subgroup")
	}
}
