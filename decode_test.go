// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

type vector struct {
	Name, Message string
	Params        struct {
		K, M uint64
		PhiF float64 `json:"phi_f"`
	}
	Key, Proof  json.RawMessage
	KeyV1       string `json:"key_v1"`
	ProofV1     string `json:"proof_v1"`
	Valid       bool
	Aggregation *struct {
		Coefficients   []string
		Key, Signature string
	}
}

func vectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile("testdata/compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []vector
	if err := json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus) == 0 {
		t.Fatal("testdata/compatibility.json contains no reference vectors")
	}
	return corpus
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWireCompatibility(t *testing.T) {
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			jk, err := DecodeAggregateVerificationKey(v.Key)
			if err != nil {
				t.Fatal(err)
			}
			bk, err := DecodeAggregateVerificationKey(unhex(t, v.KeyV1))
			if err != nil {
				t.Fatal(err)
			}
			jp, err := DecodeConcatenationProof(v.Proof)
			if err != nil {
				t.Fatal(err)
			}
			bp, err := DecodeConcatenationProof(unhex(t, v.ProofV1))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(jk, bk) || !reflect.DeepEqual(jp, bp) {
				t.Fatal("JSON and CBOR disagree")
			}
		})
	}
}

func TestOptionalSnarkSignature(t *testing.T) {
	var plain, extended vector
	for _, v := range vectors(t) {
		switch v.Name {
		case "single-signer":
			plain = v
		case "single-signer-with-snark":
			extended = v
		}
	}
	want, err := DecodeConcatenationProof(plain.Proof)
	if err != nil {
		t.Fatal(err)
	}
	for format, data := range map[string][]byte{"JSON": extended.Proof, "CBOR": unhex(t, extended.ProofV1)} {
		t.Run(format, func(t *testing.T) {
			signer, encode := mutableFirstSignature(t, data)
			// Check the rebuilt proof before using it for rejection tests.
			for _, raw := range [][]byte{data, encode()} {
				got, err := DecodeConcatenationProof(raw)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("SNARK metadata changed the decoded concatenation proof: %v", err)
				}
			}
			checkMalformedMetadata(t, signer, encode)
		})
	}
}

// Return the first signature and a function that re-encodes the proof after edits.
func mutableFirstSignature(t *testing.T, data []byte) (map[string]any, func() []byte) {
	t.Helper()
	doc, binary, err := (Verifier{}).decodeDocument(data)
	if err != nil {
		t.Fatal(err)
	}
	proof := doc.(map[string]any)
	if !binary {
		signer := proof["signatures"].([]any)[0].([]any)[0].(map[string]any)
		return signer, func() []byte {
			b, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	versioned := func(v any) []byte {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte{cborVersion}, b...)
	}
	r := reader{}
	inner := r.nested(proof["proof_bytes"]).(map[string]any)
	entries := inner["signature_bytes"].([]any)
	entry := r.nested(entries[0]).(map[string]any)
	signer := r.nested(entry["signature_bytes"]).(map[string]any)
	return signer, func() []byte {
		entry["signature_bytes"] = versioned(signer)
		entries[0] = versioned(entry)
		proof["proof_bytes"] = versioned(inner)
		return versioned(proof)
	}
}

func checkMalformedMetadata(t *testing.T, signer map[string]any, encode func() []byte) {
	t.Helper()
	meta := signer["snark_signature"].(map[string]any)
	schnorr := meta["schnorr_signature"].(map[string]any)
	check := func(fields map[string]any, name string, value any) {
		t.Helper()
		prev, present := fields[name]
		fields[name] = value
		if _, err := DecodeConcatenationProof(encode()); !errors.Is(err, ErrEncoding) {
			t.Errorf("invalid %s returned %v", name, err)
		}
		if present {
			fields[name] = prev
		} else {
			delete(fields, name)
		}
	}
	check(signer, "extra", 1)
	check(signer, "snark_signature", nil)
	check(meta, "extra", 1)
	check(meta, "snark_signer_index", nil)
	check(meta, "indices", []any{nil})
	check(meta, "schnorr_signature", map[string]any{})
	check(schnorr, "extra", 1)
	check(schnorr, "commitment_point", make([]int, schnorrComponentSize-1))
	check(schnorr, "response", make([]int, schnorrComponentSize+1))
	check(schnorr, "challenge", [schnorrComponentSize]int{256})
	delete(signer, "snark_signature")
	check(signer, "unknown_signature", meta)
}

func TestProofWireFields(t *testing.T) {
	v := vectors(t)[0]
	var proof map[string]json.RawMessage
	if err := json.Unmarshal(v.Proof, &proof); err != nil {
		t.Fatal(err)
	}
	if proof == nil {
		t.Fatal("expected a JSON proof object")
	}
	proof["extra"] = json.RawMessage("null")
	data, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeConcatenationProof(data); !errors.Is(err, ErrEncoding) {
		t.Fatalf("extra JSON field returned %v", err)
	}

	raw := unhex(t, v.ProofV1)
	var envelope map[string]any
	if err := cbor.Unmarshal(raw[1:], &envelope); err != nil {
		t.Fatal(err)
	}
	for name, fields := range map[string]map[string]any{
		"extra field":      {"signature_type": envelope["signature_type"], "proof_bytes": envelope["proof_bytes"], "extra": nil},
		"missing type":     {"proof_bytes": envelope["proof_bytes"]},
		"unsupported type": {"signature_type": uint64(1), "proof_bytes": envelope["proof_bytes"]},
	} {
		encoded, err := cbor.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeConcatenationProof(append([]byte{raw[0]}, encoded...)); !errors.Is(err, ErrEncoding) {
			t.Errorf("CBOR %s returned %v", name, err)
		}
	}
}

func TestAggregateKeyLeafCountBoundary(t *testing.T) {
	for _, leaves := range []uint64{1<<63 - 1, 1 << 63, 1<<63 + 1} {
		key := map[string]any{
			"mt_commitment": map[string]any{"root": [32]byte{}, "nr_leaves": leaves, "hasher": nil},
			"total_stake":   uint64(1),
		}
		jsonKey, err := json.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		cborKey, err := cbor.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		for format, data := range map[string][]byte{"JSON": jsonKey, "CBOR": append([]byte{1}, cborKey...)} {
			decoded, err := DecodeAggregateVerificationKey(data)
			if leaves == 1<<63-1 {
				if err != nil || decoded == nil || decoded.leaves != leaves {
					t.Errorf("%s: expected a key with %d leaves, got %v, %v", format, leaves, decoded, err)
				}
			} else if decoded != nil || !errors.Is(err, ErrEncoding) {
				t.Errorf("%s: expected ErrEncoding for %d leaves, got %v, %v", format, leaves, decoded, err)
			}
		}
	}
}

func TestDecodePolicy(t *testing.T) {
	c := vectors(t)[0]
	for _, b := range [][]byte{
		nil,
		{2, 0xa0},
		append(unhex(t, c.KeyV1), 0), bytes.Repeat([]byte{' '}, MaxEncodedBytes+1),
		bytes.Replace(c.Key, []byte(`"total_stake":`), []byte(`"total_stake":4,"total_stake":`), 1),
		bytes.Replace(c.Key, []byte(`"total_stake":`), []byte(`"Total_Stake":`), 1),
		bytes.Replace(c.Key, []byte(`"nr_leaves": 4`), []byte(`"nr_leaves": 4.0`), 1),
	} {
		if _, err := DecodeAggregateVerificationKey(b); !errors.Is(err, ErrEncoding) {
			t.Fatalf("bad key returned %v", err)
		}
	}
	var proof map[string]any
	if err := json.Unmarshal(c.Proof, &proof); err != nil {
		t.Fatal(err)
	}
	signer := proof["signatures"].([]any)[0].([]any)[0].(map[string]any)
	infinity := make([]int, 48)
	infinity[0] = 0xc0
	signer["sigma"] = infinity
	b, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeConcatenationProof(b); !errors.Is(err, ErrEncoding) {
		t.Fatal("accepted infinity")
	}
}
