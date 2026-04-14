// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import (
	"bytes"
	"encoding/hex"
	"fmt"
)

// VerificationError is raised when an attestation fails to verify.
type VerificationError struct{ msg string }

func (e *VerificationError) Error() string { return e.msg }

// TimeAttestation is a time-attesting signature (leaf in the timestamp tree).
type TimeAttestation interface {
	// TagBytes returns the 8-byte type ID.
	TagBytes() []byte
	// Serialize writes tag + varint(payload_len) + payload.
	Serialize(ctx SerializationContext) error
	// Equal reports whether two attestations are identical.
	Equal(other TimeAttestation) bool
	// Less provides a total order.
	Less(other TimeAttestation) bool
	// String returns a human-readable description.
	String() string
}

// Attestation type tag bytes (8 bytes each).
var (
	tagBitcoin  = mustDecodeHex("0588960d73d71901")
	tagLitecoin = mustDecodeHex("06869a0d73d71b45")
	tagPending  = mustDecodeHex("83dfe30d2ef90c8e")
)

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

const (
	attestationTagSize     = 8
	maxAttestationPayload  = 8192
	maxPendingURILength    = 1000
)

// DeserializeAttestation reads a TimeAttestation from ctx.
// Format: tag(8 bytes) + varint(payload_len) + payload
func DeserializeAttestation(ctx DeserializationContext) (TimeAttestation, error) {
	tag, err := ctx.ReadBytes(attestationTagSize)
	if err != nil {
		return nil, err
	}
	payload, err := ctx.ReadVarBytes(maxAttestationPayload)
	if err != nil {
		return nil, err
	}
	inner := NewBytesDeserializationContext(payload)

	switch {
	case bytes.Equal(tag, tagPending):
		return deserializePendingAttestation(inner)
	case bytes.Equal(tag, tagBitcoin):
		return deserializeBitcoinAttestation(inner)
	case bytes.Equal(tag, tagLitecoin):
		return deserializeLitecoinAttestation(inner)
	default:
		return &UnknownAttestation{tag: tag, payload: payload}, nil
	}
}

// serializeAttestationPayload writes tag + varint(payload_len) + payload.
func serializeAttestationWith(ctx SerializationContext, tag []byte, payload []byte) error {
	if err := ctx.WriteBytes(tag); err != nil {
		return err
	}
	return ctx.WriteVarBytes(payload)
}

// --- BitcoinBlockHeaderAttestation ---

// BitcoinBlockHeaderAttestation attests that a commitment is the merkle root
// of a specific Bitcoin block at the given height.
type BitcoinBlockHeaderAttestation struct {
	Height uint64
}

func deserializeBitcoinAttestation(ctx *BytesDeserializationContext) (*BitcoinBlockHeaderAttestation, error) {
	height, err := ctx.ReadVarUint()
	if err != nil {
		return nil, err
	}
	return &BitcoinBlockHeaderAttestation{Height: height}, nil
}

func (a *BitcoinBlockHeaderAttestation) TagBytes() []byte { return tagBitcoin }

func (a *BitcoinBlockHeaderAttestation) Serialize(ctx SerializationContext) error {
	payload := NewBytesSerializationContext()
	if err := payload.WriteVarUint(a.Height); err != nil {
		return err
	}
	return serializeAttestationWith(ctx, tagBitcoin, payload.GetBytes())
}

func (a *BitcoinBlockHeaderAttestation) Equal(other TimeAttestation) bool {
	o, ok := other.(*BitcoinBlockHeaderAttestation)
	return ok && a.Height == o.Height
}

func (a *BitcoinBlockHeaderAttestation) Less(other TimeAttestation) bool {
	o, ok := other.(*BitcoinBlockHeaderAttestation)
	if !ok {
		return bytes.Compare(tagBitcoin, other.TagBytes()) < 0
	}
	return a.Height < o.Height
}

func (a *BitcoinBlockHeaderAttestation) String() string {
	return fmt.Sprintf("BitcoinBlockHeader(%d)", a.Height)
}

// VerifyAgainstMerkleRoot verifies that digest equals the block merkle root
// (stored as little-endian bytes, matching python-bitcoinlib's hashMerkleRoot).
// Returns nTime (Unix timestamp) on success.
func (a *BitcoinBlockHeaderAttestation) VerifyAgainstMerkleRoot(digest []byte, merkleRootLE []byte, nTime int64) (int64, error) {
	if len(digest) != 32 {
		return 0, &VerificationError{msg: fmt.Sprintf("expected digest with length 32 bytes; got %d bytes", len(digest))}
	}
	if !bytes.Equal(digest, merkleRootLE) {
		return 0, &VerificationError{msg: "digest does not match merkleroot"}
	}
	return nTime, nil
}

// --- LitecoinBlockHeaderAttestation ---

type LitecoinBlockHeaderAttestation struct {
	Height uint64
}

func deserializeLitecoinAttestation(ctx *BytesDeserializationContext) (*LitecoinBlockHeaderAttestation, error) {
	height, err := ctx.ReadVarUint()
	if err != nil {
		return nil, err
	}
	return &LitecoinBlockHeaderAttestation{Height: height}, nil
}

func (a *LitecoinBlockHeaderAttestation) TagBytes() []byte { return tagLitecoin }

func (a *LitecoinBlockHeaderAttestation) Serialize(ctx SerializationContext) error {
	payload := NewBytesSerializationContext()
	if err := payload.WriteVarUint(a.Height); err != nil {
		return err
	}
	return serializeAttestationWith(ctx, tagLitecoin, payload.GetBytes())
}

func (a *LitecoinBlockHeaderAttestation) Equal(other TimeAttestation) bool {
	o, ok := other.(*LitecoinBlockHeaderAttestation)
	return ok && a.Height == o.Height
}

func (a *LitecoinBlockHeaderAttestation) Less(other TimeAttestation) bool {
	o, ok := other.(*LitecoinBlockHeaderAttestation)
	if !ok {
		return bytes.Compare(tagLitecoin, other.TagBytes()) < 0
	}
	return a.Height < o.Height
}

func (a *LitecoinBlockHeaderAttestation) String() string {
	return fmt.Sprintf("LitecoinBlockHeader(%d)", a.Height)
}

// --- PendingAttestation ---

const allowedURIChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:"

// PendingAttestation records a URI of a remote calendar server that will
// provide a complete attestation once the Bitcoin transaction is confirmed.
type PendingAttestation struct {
	URI string
}

func NewPendingAttestation(uri string) (*PendingAttestation, error) {
	if err := checkURI(uri); err != nil {
		return nil, err
	}
	return &PendingAttestation{URI: uri}, nil
}

func checkURI(uri string) error {
	if len(uri) > maxPendingURILength {
		return fmt.Errorf("URI exceeds maximum length")
	}
	for _, c := range uri {
		if !containsRune(allowedURIChars, c) {
			return fmt.Errorf("URI contains invalid character %q", c)
		}
	}
	return nil
}

func containsRune(s string, r rune) bool {
	for _, c := range s {
		if c == r {
			return true
		}
	}
	return false
}

func deserializePendingAttestation(ctx *BytesDeserializationContext) (*PendingAttestation, error) {
	uriBytes, err := ctx.ReadVarBytes(maxPendingURILength)
	if err != nil {
		return nil, err
	}
	uri := string(uriBytes)
	if err := checkURI(uri); err != nil {
		return nil, newDeserializationError("invalid pending attestation URI: %s", err)
	}
	return &PendingAttestation{URI: uri}, nil
}

func (a *PendingAttestation) TagBytes() []byte { return tagPending }

func (a *PendingAttestation) Serialize(ctx SerializationContext) error {
	payload := NewBytesSerializationContext()
	if err := payload.WriteVarBytes([]byte(a.URI)); err != nil {
		return err
	}
	return serializeAttestationWith(ctx, tagPending, payload.GetBytes())
}

func (a *PendingAttestation) Equal(other TimeAttestation) bool {
	o, ok := other.(*PendingAttestation)
	return ok && a.URI == o.URI
}

func (a *PendingAttestation) Less(other TimeAttestation) bool {
	o, ok := other.(*PendingAttestation)
	if !ok {
		return bytes.Compare(tagPending, other.TagBytes()) < 0
	}
	return a.URI < o.URI
}

func (a *PendingAttestation) String() string {
	return fmt.Sprintf("PendingAttestation(%q)", a.URI)
}

// --- UnknownAttestation ---

type UnknownAttestation struct {
	tag     []byte
	payload []byte
}

func (a *UnknownAttestation) TagBytes() []byte { return a.tag }

func (a *UnknownAttestation) Serialize(ctx SerializationContext) error {
	return serializeAttestationWith(ctx, a.tag, a.payload)
}

func (a *UnknownAttestation) Equal(other TimeAttestation) bool {
	o, ok := other.(*UnknownAttestation)
	return ok && bytes.Equal(a.tag, o.tag) && bytes.Equal(a.payload, o.payload)
}

func (a *UnknownAttestation) Less(other TimeAttestation) bool {
	if !bytes.Equal(a.tag, other.TagBytes()) {
		return bytes.Compare(a.tag, other.TagBytes()) < 0
	}
	if o, ok := other.(*UnknownAttestation); ok {
		return bytes.Compare(a.payload, o.payload) < 0
	}
	return false
}

func (a *UnknownAttestation) String() string {
	return fmt.Sprintf("UnknownAttestation(%x)", a.tag)
}
