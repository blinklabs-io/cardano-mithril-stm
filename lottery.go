// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"fmt"
	"math"
	"math/big"
	"slices"
)

func logOneMinusPhi(phi float64) *big.Rat {
	return new(big.Rat).SetFloat64(correctlyRoundedLog(1 - phi))
}

func lotteryArgument(logPhi *big.Rat, stake, total uint64) *big.Rat {
	// A signer with fraction w of the registered stake wins a draw with probability 1 - (1 - phi)^w.
	ratio := new(big.Rat).SetFrac(new(big.Int).SetUint64(stake), new(big.Int).SetUint64(total))
	return ratio.Neg(ratio.Mul(ratio, logPhi))
}

// checkDraw follows the num-integer backend of mithril-stm 0.13.0. The digest
// is little endian. Compare 2^512/(2^512 - ev) against exp(x).
func (ver Verifier) checkDraw(digest []byte, x *big.Rat) error {
	slices.Reverse(digest)
	evMax := new(big.Int).Lsh(big.NewInt(1), 512)
	q := new(big.Rat).SetFrac(evMax, new(big.Int).Sub(evMax, new(big.Int).SetBytes(digest)))
	term := new(big.Rat).Set(x)
	sum := big.NewRat(1, 1)
	for n := int64(1); n <= 1000; n++ {
		if ver.Charge != nil {
			width := 1
			for _, v := range []*big.Rat{q, x, term, sum} {
				width = max(width, v.Num().BitLen(), v.Denom().BitLen())
			}
			words := uint64((width + 63) / 64)
			if err := ver.charge(TaylorWordSquares, words*words); err != nil {
				return err
			}
		}
		sum.Add(sum, term)
		term.Mul(term, x)
		term.Quo(term, big.NewRat(n+1, 1))
		// Mithril decides the draw once q lies outside the partial sum's margin of three times the next term.
		bound := new(big.Rat).Mul(term, big.NewRat(3, 1))
		if q.Cmp(new(big.Rat).Add(sum, bound)) > 0 {
			return fmt.Errorf("%w: lottery", ErrInvalidProof)
		}
		if q.Cmp(new(big.Rat).Sub(sum, bound)) < 0 {
			return nil
		}
	}
	return fmt.Errorf("%w: lottery", ErrInvalidProof)
}

// Logarithm routines adapted from the Apache-2.0 Cardano IBC light client.
// correctlyRoundedLog returns ln(x) for x in (0, 1) rounded to the nearest
// binary64. math.Log can differ in its last bit between architectures, because
// the compiler may fuse its multiply-adds on some of them.
func correctlyRoundedLog(x float64) float64 {
	const precision = 256
	mantissa, exponent := math.Frexp(x)
	result := new(big.Float).SetPrec(precision).SetInt64(int64(exponent))
	result.Mul(result, atanhSeriesLog(new(big.Float).SetPrec(precision).SetInt64(2), precision))
	result.Add(result, atanhSeriesLog(new(big.Float).SetPrec(precision).SetFloat64(mantissa), precision))
	value, _ := result.Float64()
	return value
}

// atanhSeriesLog returns ln(m) = 2 atanh((m-1)/(m+1)) for m in [1/2, 2].
func atanhSeriesLog(m *big.Float, precision uint) *big.Float {
	one := new(big.Float).SetPrec(precision).SetInt64(1)
	z := new(big.Float).SetPrec(precision).Quo(
		new(big.Float).SetPrec(precision).Sub(m, one),
		new(big.Float).SetPrec(precision).Add(m, one),
	)
	z2 := new(big.Float).SetPrec(precision).Mul(z, z)
	sum := new(big.Float).SetPrec(precision).Set(z)
	power := new(big.Float).SetPrec(precision).Set(z)
	for n := int64(3); z.Sign() != 0; n += 2 {
		power.Mul(power, z2)
		term := new(big.Float).SetPrec(precision).Quo(power, new(big.Float).SetPrec(precision).SetInt64(n))
		if term.Sign() == 0 || term.MantExp(nil) < sum.MantExp(nil)-int(precision)-8 {
			break
		}
		sum.Add(sum, term)
	}
	return sum.Mul(sum, new(big.Float).SetPrec(precision).SetInt64(2))
}
