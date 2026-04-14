// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// Original Python implementation: https://github.com/opentimestamps/opentimestamps-client
//
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package core implements the consensus-critical OpenTimestamps serialization
// and deserialization logic using LEB128-encoded variable-length integers.
package core

import (
	"bytes"
	"fmt"
	"io"
)

// Errors returned during deserialization.

type DeserializationError struct{ msg string }

func (e *DeserializationError) Error() string { return e.msg }

func newDeserializationError(format string, args ...any) *DeserializationError {
	return &DeserializationError{msg: fmt.Sprintf(format, args...)}
}

type BadMagicError struct {
	Expected []byte
	Actual   []byte
}

func (e *BadMagicError) Error() string {
	return fmt.Sprintf("expected magic bytes 0x%x, but got 0x%x instead", e.Expected, e.Actual)
}

type TruncationError struct{ msg string }

func (e *TruncationError) Error() string { return e.msg }

type TrailingGarbageError struct{ msg string }

func (e *TrailingGarbageError) Error() string { return e.msg }

type RecursionLimitError struct{ msg string }

func (e *RecursionLimitError) Error() string { return e.msg }

type UnsupportedMajorVersion struct{ Version int }

func (e *UnsupportedMajorVersion) Error() string {
	return fmt.Sprintf("version %d detached timestamp files are not supported", e.Version)
}

// SerializationContext writes data to some output.
type SerializationContext interface {
	WriteBytes(b []byte) error
	WriteVarUint(v uint64) error
	WriteVarBytes(b []byte) error
	WriteUint8(v uint8) error
}

// DeserializationContext reads data from some input.
type DeserializationContext interface {
	ReadBytes(n int) ([]byte, error)
	ReadVarUint() (uint64, error)
	ReadVarBytes(maxLen int) ([]byte, error)
	ReadVarBytesMinLen(maxLen, minLen int) ([]byte, error)
	ReadUint8() (uint8, error)
	AssertMagic(expected []byte) error
	AssertEOF() error
}

// StreamSerializationContext writes to an io.Writer.
type StreamSerializationContext struct {
	w io.Writer
}

func NewStreamSerializationContext(w io.Writer) *StreamSerializationContext {
	return &StreamSerializationContext{w: w}
}

func (c *StreamSerializationContext) WriteBytes(b []byte) error {
	_, err := c.w.Write(b)
	return err
}

func (c *StreamSerializationContext) WriteUint8(v uint8) error {
	_, err := c.w.Write([]byte{v})
	return err
}

// WriteVarUint encodes an unsigned integer using LEB128 (unsigned little-endian base-128).
func (c *StreamSerializationContext) WriteVarUint(v uint64) error {
	if v == 0 {
		_, err := c.w.Write([]byte{0x00})
		return err
	}
	for v != 0 {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		if _, err := c.w.Write([]byte{b}); err != nil {
			return err
		}
	}
	return nil
}

// WriteVarBytes writes a length-prefixed byte slice.
func (c *StreamSerializationContext) WriteVarBytes(b []byte) error {
	if err := c.WriteVarUint(uint64(len(b))); err != nil {
		return err
	}
	return c.WriteBytes(b)
}

// StreamDeserializationContext reads from an io.Reader.
type StreamDeserializationContext struct {
	r   io.Reader
	buf []byte // 1-byte read buffer
}

func NewStreamDeserializationContext(r io.Reader) *StreamDeserializationContext {
	return &StreamDeserializationContext{r: r, buf: make([]byte, 1)}
}

func (c *StreamDeserializationContext) ReadBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(c.r, b); err != nil {
		if err == io.ErrUnexpectedEOF || err == io.EOF {
			return nil, &TruncationError{msg: fmt.Sprintf("tried to read %d bytes but got truncated data", n)}
		}
		return nil, err
	}
	return b, nil
}

func (c *StreamDeserializationContext) ReadUint8() (uint8, error) {
	b, err := c.ReadBytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

// ReadVarUint decodes a LEB128-encoded unsigned integer.
func (c *StreamDeserializationContext) ReadVarUint() (uint64, error) {
	var value uint64
	var shift uint
	for {
		b, err := c.ReadUint8()
		if err != nil {
			return 0, err
		}
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
	}
	return value, nil
}

// ReadVarBytes reads a length-prefixed byte slice with a maximum length.
func (c *StreamDeserializationContext) ReadVarBytes(maxLen int) ([]byte, error) {
	return c.ReadVarBytesMinLen(maxLen, 0)
}

func (c *StreamDeserializationContext) ReadVarBytesMinLen(maxLen, minLen int) ([]byte, error) {
	l, err := c.ReadVarUint()
	if err != nil {
		return nil, err
	}
	if int(l) > maxLen {
		return nil, newDeserializationError("varbytes max length exceeded; %d > %d", l, maxLen)
	}
	if int(l) < minLen {
		return nil, newDeserializationError("varbytes min length not met; %d < %d", l, minLen)
	}
	return c.ReadBytes(int(l))
}

// AssertMagic reads and verifies magic bytes.
func (c *StreamDeserializationContext) AssertMagic(expected []byte) error {
	actual := make([]byte, len(expected))
	if _, err := io.ReadFull(c.r, actual); err != nil {
		actual = actual[:0]
	}
	if !bytes.Equal(expected, actual) {
		return &BadMagicError{Expected: expected, Actual: actual}
	}
	return nil
}

// AssertEOF verifies no remaining data exists.
func (c *StreamDeserializationContext) AssertEOF() error {
	extra := make([]byte, 1)
	n, _ := c.r.Read(extra)
	if n > 0 {
		return &TrailingGarbageError{msg: "trailing garbage found after end of deserialized data"}
	}
	return nil
}

// BytesSerializationContext serializes to an in-memory buffer.
type BytesSerializationContext struct {
	StreamSerializationContext
	buf *bytes.Buffer
}

func NewBytesSerializationContext() *BytesSerializationContext {
	buf := &bytes.Buffer{}
	return &BytesSerializationContext{
		StreamSerializationContext: StreamSerializationContext{w: buf},
		buf:                        buf,
	}
}

func (c *BytesSerializationContext) GetBytes() []byte {
	return c.buf.Bytes()
}

// BytesDeserializationContext deserializes from an in-memory buffer.
type BytesDeserializationContext struct {
	StreamDeserializationContext
}

func NewBytesDeserializationContext(data []byte) *BytesDeserializationContext {
	return &BytesDeserializationContext{
		StreamDeserializationContext: StreamDeserializationContext{
			r:   bytes.NewReader(data),
			buf: make([]byte, 1),
		},
	}
}
