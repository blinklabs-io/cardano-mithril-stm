// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
)

type charge struct {
	work  Work
	units uint64
}

func runVector(t *testing.T, v vector, binary bool, ver Verifier) error {
	t.Helper()
	key, proof := []byte(v.Key), []byte(v.Proof)
	if binary {
		key, proof = unhex(t, v.KeyV1), unhex(t, v.ProofV1)
	}
	k, err := ver.DecodeAggregateVerificationKey(key)
	if err != nil {
		return err
	}
	p, err := ver.DecodeConcatenationProof(proof)
	if err != nil {
		return err
	}
	return ver.Verify(unhex(t, v.Message), k, Parameters(v.Params), p)
}

func workTrace(t *testing.T, v vector, binary bool) ([]charge, error) {
	t.Helper()
	var trace []charge
	err := runVector(t, v, binary, Verifier{Charge: func(w Work, u uint64) error { trace = append(trace, charge{w, u}); return nil }})
	return trace, err
}

func traceDigest(trace []charge) string {
	h := sha256.New()
	for _, c := range trace {
		_, _ = fmt.Fprintf(h, "%s %d\n", c.work, c.units)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// Both builds compare to the same digest of the complete ordered trace.
func TestWorkTraces(t *testing.T) {
	data, err := os.ReadFile("testdata/work-traces.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]string
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors(t) {
		for _, binary := range []bool{false, true} {
			name := fmt.Sprintf("%s/cbor=%t", v.Name, binary)
			trace, err := workTrace(t, v, binary)
			if (err == nil) != v.Valid || traceDigest(trace) != expected[name] {
				t.Errorf("%s: %v, trace %s", name, err, traceDigest(trace))
			}
			delete(expected, name)
		}
	}
	if len(expected) != 0 {
		t.Fatal("unused work traces", expected)
	}
}

func TestRefusalStopsAtBoundary(t *testing.T) {
	refused := errors.New("host limit")
	for _, v := range vectors(t) {
		for _, binary := range []bool{false, true} {
			trace, _ := workTrace(t, v, binary)
			for stop := range trace {
				var got []charge
				ver := Verifier{Charge: func(w Work, u uint64) error {
					got = append(got, charge{w, u})
					if len(got) == stop+1 {
						return refused
					}
					return nil
				}}
				err := runVector(t, v, binary, ver)
				if !errors.Is(err, refused) || !errors.Is(err, ErrBudget) || !reflect.DeepEqual(got, trace[:stop+1]) {
					t.Fatalf("%s cbor=%t stop=%d: %v, %d calls", v.Name, binary, stop, err, len(got))
				}
			}
		}
	}
}

func TestReaderStopsConvertingAfterRefusal(t *testing.T) {
	r := reader{err: ErrBudget, ver: Verifier{Charge: func(Work, uint64) error {
		t.Fatal("charged work after refusal")
		return nil
	}}}
	var values any = []any{uint64(1), uint64(2)}
	if r.object(map[string]any{"stake": uint64(1)}, "stake") != nil {
		t.Error("returned an object after refusal")
	}
	if r.number(uint64(1)) != 0 || r.list(values, 1, 2) != nil {
		t.Error("returned a field after refusal")
	}
	if r.bytes([]byte{1, 2}, 2, 2) != nil || r.bytes(values, 2, 2) != nil {
		t.Error("returned bytes after refusal")
	}
	if r.indices(values, 2) != nil {
		t.Error("converted signer indices after refusal")
	}
	if r.nested([]byte{1, 0xa0}) != nil || r.err != ErrBudget {
		t.Errorf("expected the original refusal, got %v", r.err)
	}
	if allocs := testing.AllocsPerRun(10, func() {
		r.indices(values, 2)
		r.bytes(values, 2, 2)
	}); allocs != 0 {
		t.Errorf("allocated after refusal: %v allocations per run", allocs)
	}
}

func TestExactBudget(t *testing.T) {
	v := vectors(t)[0]
	trace, _ := workTrace(t, v, false)
	var exact uint64
	for _, c := range trace {
		exact += c.units
	}
	for _, limit := range []uint64{exact - 1, exact} {
		remaining := limit
		err := runVector(t, v, false, Verifier{Charge: func(_ Work, units uint64) error {
			if units > remaining {
				return errors.New("limit reached")
			}
			remaining -= units
			return nil
		}})
		if limit == exact && (err != nil || remaining != 0) {
			t.Fatalf("exact budget: %v, %d left", err, remaining)
		}
		if limit < exact && !errors.Is(err, ErrBudget) {
			t.Fatalf("below budget: %v", err)
		}
	}
}

func TestMalformedInputWork(t *testing.T) {
	var got []charge
	ver := Verifier{Charge: func(w Work, u uint64) error { got = append(got, charge{w, u}); return nil }}
	if _, err := ver.DecodeConcatenationProof([]byte("{")); !errors.Is(err, ErrEncoding) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []charge{{InputBytes, 1}}) {
		t.Fatal(got)
	}
}
