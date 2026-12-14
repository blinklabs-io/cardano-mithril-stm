// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package mithril

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"

	"github.com/fxamacker/cbor/v2"
)

// MaxEncodedBytes applies to each key and proof after transport hex decoding.
const (
	MaxEncodedBytes = 1 << 20
	maxDepth        = 16
	maxSigners      = 4096
	maxIndices      = 65536
)

// ErrEncoding identifies inputs outside the supported STM wire profile.
var ErrEncoding = errors.New("invalid Mithril encoding")

var cborMode = func() cbor.DecMode {
	m, err := (cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: maxDepth,
		MaxArrayElements: MaxEncodedBytes, MaxMapPairs: 16, IndefLength: cbor.IndefLengthAllowed,
		TagsMd: cbor.TagsForbidden, DefaultMapType: reflect.TypeFor[map[string]any](),
		DefaultByteStringType: reflect.TypeFor[[]byte](),
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Parse JSON with exact unsigned integers and case-sensitive, unique field names.
func readJSON(d *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("nesting exceeds %d", maxDepth)
	}
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch tok := tok.(type) {
	case json.Number:
		return strconv.ParseUint(string(tok), 10, 64)
	case nil:
		return nil, nil
	case json.Delim:
		switch tok {
		case '{':
			obj := make(map[string]any)
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				name, ok := k.(string)
				if !ok {
					return nil, errors.New("expected field name")
				}
				if _, ok := obj[name]; ok {
					return nil, fmt.Errorf("duplicate field %q", name)
				}
				if len(obj) >= 16 {
					return nil, errors.New("excess fields")
				}
				obj[name], err = readJSON(d, depth+1)
				if err != nil {
					return nil, err
				}
			}
			_, err = d.Token()
			return obj, err
		case '[':
			list := []any{}
			for d.More() {
				if len(list) >= maxIndices {
					return nil, errors.New("excess array elements")
				}
				v, err := readJSON(d, depth+1)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err = d.Token()
			return list, err
		}
	}
	return nil, errors.New("unexpected JSON value")
}

func (ver Verifier) decodeDocument(data []byte) (any, bool, error) {
	if len(data) == 0 || len(data) > MaxEncodedBytes {
		return nil, false, fmt.Errorf("%w: input length %d", ErrEncoding, len(data))
	}
	if err := ver.charge(InputBytes, uint64(len(data))); err != nil {
		return nil, false, err
	}
	if data[0] == cborVersion {
		v, err := readCBOR(data)
		return v, true, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := readJSON(d, 0)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, false, fmt.Errorf("%w: trailing data", ErrEncoding)
	}
	return v, false, nil
}

func readCBOR(data []byte) (any, error) {
	if len(data) < 2 || len(data) > MaxEncodedBytes || data[0] != cborVersion {
		return nil, fmt.Errorf("%w: expected CBOR version %d", ErrEncoding, cborVersion)
	}
	var v any
	if err := cborMode.Unmarshal(data[1:], &v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	return v, nil
}

// reader stops converting fields after the first decoding error or budget refusal.
type reader struct {
	err error
	ver Verifier
}

func (r *reader) fail(msg string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s", ErrEncoding, msg)
	}
}

func (r *reader) object(v any, keys ...string) map[string]any {
	if r.err != nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(keys) {
		r.fail("unexpected object fields")
		return nil
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			r.fail("missing " + k)
			return nil
		}
	}
	return m
}

func (r *reader) objectWithOptional(v any, optional string, required ...string) map[string]any {
	m, _ := v.(map[string]any)
	if value, present := m[optional]; present {
		if value == nil {
			r.fail("unexpected null " + optional)
			return nil
		}
		required = append(required, optional)
	}
	return r.object(v, required...)
}

func (r *reader) number(v any) uint64 {
	if r.err != nil {
		return 0
	}
	n, ok := v.(uint64)
	if !ok {
		r.fail("expected unsigned integer")
	}
	return n
}

func (r *reader) list(v any, min, max int) []any {
	if r.err != nil {
		return nil
	}
	a, ok := v.([]any)
	if !ok || len(a) < min || len(a) > max {
		r.fail("invalid array length")
		return nil
	}
	return a
}

func (r *reader) bytes(v any, min, max int) []byte {
	if r.err != nil {
		return nil
	}
	if b, ok := v.([]byte); ok {
		if len(b) < min || len(b) > max {
			r.fail("invalid byte length")
			return nil
		}
		return b
	}
	a := r.list(v, min, max)
	if r.err != nil {
		return nil
	}
	b := make([]byte, len(a))
	for i, v := range a {
		n := r.number(v)
		if n > 255 {
			r.fail("byte out of range")
		}
		if r.err != nil {
			return nil
		}
		b[i] = byte(n)
	}
	return b
}

func (r *reader) nested(v any) any {
	if r.err != nil {
		return nil
	}
	b := r.bytes(v, 2, MaxEncodedBytes)
	if r.err != nil {
		return nil
	}
	if err := r.ver.charge(NestedCBORBytes, uint64(len(b))); err != nil {
		r.err = err
		return nil
	}
	x, err := readCBOR(b)
	if err != nil {
		r.err = err
	}
	return x
}

func (r *reader) indices(v any, max int) []uint64 {
	a := r.list(v, 1, max)
	if r.err != nil {
		return nil
	}
	ns := make([]uint64, len(a))
	for i, n := range a {
		ns[i] = r.number(n)
		if r.err != nil {
			return nil
		}
	}
	return ns
}
