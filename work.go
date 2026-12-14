// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"errors"
	"fmt"
)

// Work identifies a logical operation. Units and order are independent of the BLS backend.
type Work string

const (
	InputBytes        Work = "input_bytes"
	NestedCBORBytes   Work = "nested_cbor_bytes"
	DecodePoint       Work = "decode_point"
	IndexVisit        Work = "index_visit"
	MembershipHash    Work = "membership_hash"
	AggregateSigner   Work = "aggregate_signer"
	Pairing           Work = "pairing"
	MessageBytes      Work = "message_bytes"
	PrepareLottery    Work = "prepare_lottery"
	LotteryDraw       Work = "lottery_draw"
	TaylorWordSquares Work = "taylor_word_squares"
)

// ErrBudget identifies a refusal by the caller's work hook.
var ErrBudget = errors.New("verification work budget exhausted")

// Verifier calls Charge before the corresponding work. Returning an error stops
// the operation. The zero value has the same behavior as the package functions.
type Verifier struct{ Charge func(Work, uint64) error }

func (v Verifier) charge(work Work, units uint64) error {
	if v.Charge != nil {
		if err := v.Charge(work, units); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrBudget, work, err)
		}
	}
	return nil
}
