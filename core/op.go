// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import (
	"bytes"
	"crypto/sha1"   //nolint:gosec // SHA1 is fine for timestamping
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"

	"golang.org/x/crypto/ripemd160" //nolint:staticcheck
)

const (
	MaxMsgLength    = 4096
	MaxResultLength = 4096
)

// Op is a single step in a timestamp proof: it transforms a message into
// a result.
type Op interface {
	// Tag returns the one-byte tag identifying this operation.
	Tag() byte
	// Apply applies the operation to msg and returns the result.
	Apply(msg []byte) ([]byte, error)
	// Serialize writes the operation to ctx.
	Serialize(ctx SerializationContext) error
	// Arg returns the binary argument for BinaryOps, or nil for UnaryOps.
	Arg() []byte
	// String returns a human-readable representation.
	String() string
	// Equal returns true if both ops are identical.
	Equal(other Op) bool
	// Less provides a total order for use in sorted maps.
	Less(other Op) bool
}

// opKey is used as a map key for Op values.
type opKey struct {
	tag byte
	arg string // hex-encoded arg or "" for unary ops
}

func OpToKey(op Op) opKey {
	arg := op.Arg()
	if arg == nil {
		return opKey{tag: op.Tag()}
	}
	return opKey{tag: op.Tag(), arg: hex.EncodeToString(arg)}
}

// DeserializeOp reads an Op from the deserialization context given the already-
// read tag byte.
func DeserializeOpFromTag(ctx DeserializationContext, tag byte) (Op, error) {
	switch tag {
	case TagSHA1:
		return OpSHA1{}, nil
	case TagRIPEMD160:
		return OpRIPEMD160{}, nil
	case TagSHA256:
		return OpSHA256{}, nil
	case TagKECCAK256:
		return OpKECCAK256{}, nil
	case TagHexlify:
		return OpHexlify{}, nil
	case TagReverse:
		return OpReverse{}, nil
	case TagAppend:
		arg, err := ctx.ReadVarBytesMinLen(MaxResultLength, 1)
		if err != nil {
			return nil, err
		}
		return OpAppend{arg: arg}, nil
	case TagPrepend:
		arg, err := ctx.ReadVarBytesMinLen(MaxResultLength, 1)
		if err != nil {
			return nil, err
		}
		return OpPrepend{arg: arg}, nil
	default:
		return nil, newDeserializationError("unknown operation tag 0x%02x", tag)
	}
}

// DeserializeOp reads the tag byte then dispatches.
func DeserializeOp(ctx DeserializationContext) (Op, error) {
	tag, err := ctx.ReadUint8()
	if err != nil {
		return nil, err
	}
	return DeserializeOpFromTag(ctx, tag)
}

// Operation tag constants — taken from the Python library.
const (
	TagSHA1      = byte(0x02)
	TagRIPEMD160 = byte(0x03)
	TagSHA256    = byte(0x08)
	TagKECCAK256 = byte(0x67)
	TagAppend    = byte(0xf0)
	TagPrepend   = byte(0xf1)
	TagReverse   = byte(0xf2)
	TagHexlify   = byte(0xf3)
)

// --- Unary crypto ops ---

type cryptoOp struct {
	tag          byte
	name         string
	digestLength int
	newHasher    func() hash.Hash
}

func (o cryptoOp) Tag() byte    { return o.tag }
func (o cryptoOp) Arg() []byte  { return nil }
func (o cryptoOp) String() string { return o.name }
func (o cryptoOp) Equal(other Op) bool {
	return other.Tag() == o.tag && other.Arg() == nil
}
func (o cryptoOp) Less(other Op) bool {
	if o.tag != other.Tag() {
		return o.tag < other.Tag()
	}
	return false
}
func (o cryptoOp) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{o.tag})
}
func (o cryptoOp) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long: %d > %d", len(msg), MaxMsgLength)
	}
	h := o.newHasher()
	h.Write(msg)
	result := h.Sum(nil)
	if len(result) > MaxResultLength {
		return nil, fmt.Errorf("result too long: %d > %d", len(result), MaxResultLength)
	}
	return result, nil
}
func (o cryptoOp) HashReader(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	h := o.newHasher()
	buf := make([]byte, 1<<20)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return h.Sum(nil), nil
}

// OpSHA1 computes SHA1 of its message.
type OpSHA1 struct{}

func (OpSHA1) Tag() byte   { return TagSHA1 }
func (OpSHA1) Arg() []byte { return nil }
func (OpSHA1) String() string { return "sha1" }
func (OpSHA1) Equal(other Op) bool { return other.Tag() == TagSHA1 && other.Arg() == nil }
func (OpSHA1) Less(other Op) bool {
	if TagSHA1 != other.Tag() {
		return TagSHA1 < other.Tag()
	}
	return false
}
func (OpSHA1) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{TagSHA1})
}
func (OpSHA1) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long")
	}
	h := sha1.New() //nolint:gosec
	h.Write(msg)
	return h.Sum(nil), nil
}
func (OpSHA1) HashReader(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	h := sha1.New() //nolint:gosec
	buf := make([]byte, 1<<20)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return h.Sum(nil), nil
}
func (OpSHA1) DigestLength() int { return 20 }
func (OpSHA1) HashLibName() string { return "sha1" }

// OpRIPEMD160 computes RIPEMD-160 of its message.
type OpRIPEMD160 struct{}

func (OpRIPEMD160) Tag() byte    { return TagRIPEMD160 }
func (OpRIPEMD160) Arg() []byte  { return nil }
func (OpRIPEMD160) String() string { return "ripemd160" }
func (OpRIPEMD160) Equal(other Op) bool { return other.Tag() == TagRIPEMD160 && other.Arg() == nil }
func (OpRIPEMD160) Less(other Op) bool {
	if TagRIPEMD160 != other.Tag() {
		return TagRIPEMD160 < other.Tag()
	}
	return false
}
func (OpRIPEMD160) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{TagRIPEMD160})
}
func (OpRIPEMD160) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long")
	}
	h := ripemd160.New()
	h.Write(msg)
	return h.Sum(nil), nil
}
func (OpRIPEMD160) HashReader(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	h := ripemd160.New()
	buf := make([]byte, 1<<20)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return h.Sum(nil), nil
}
func (OpRIPEMD160) DigestLength() int { return 20 }
func (OpRIPEMD160) HashLibName() string { return "ripemd160" }

// OpSHA256 computes SHA256 of its message.
type OpSHA256 struct{}

func (OpSHA256) Tag() byte    { return TagSHA256 }
func (OpSHA256) Arg() []byte  { return nil }
func (OpSHA256) String() string { return "sha256" }
func (OpSHA256) Equal(other Op) bool { return other.Tag() == TagSHA256 && other.Arg() == nil }
func (OpSHA256) Less(other Op) bool {
	if TagSHA256 != other.Tag() {
		return TagSHA256 < other.Tag()
	}
	return false
}
func (OpSHA256) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{TagSHA256})
}
func (OpSHA256) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long: %d > %d", len(msg), MaxMsgLength)
	}
	h := sha256.Sum256(msg)
	return h[:], nil
}
func (OpSHA256) HashReader(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return h.Sum(nil), nil
}
func (OpSHA256) DigestLength() int { return 32 }
func (OpSHA256) HashLibName() string { return "sha256" }

// OpKECCAK256 computes Keccak-256 of its message.
// Note: this requires golang.org/x/crypto/sha3.
type OpKECCAK256 struct{}

func (OpKECCAK256) Tag() byte    { return TagKECCAK256 }
func (OpKECCAK256) Arg() []byte  { return nil }
func (OpKECCAK256) String() string { return "keccak256" }
func (OpKECCAK256) Equal(other Op) bool { return other.Tag() == TagKECCAK256 && other.Arg() == nil }
func (OpKECCAK256) Less(other Op) bool {
	if TagKECCAK256 != other.Tag() {
		return TagKECCAK256 < other.Tag()
	}
	return false
}
func (OpKECCAK256) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{TagKECCAK256})
}
func (OpKECCAK256) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long")
	}
	// Use golang.org/x/crypto/sha3 LegacyKeccak256
	// Import is in a separate file to keep this clean.
	return keccak256(msg)
}
func (OpKECCAK256) DigestLength() int { return 32 }

// OpHexlify converts bytes to their lowercase hex representation.
type OpHexlify struct{}

func (OpHexlify) Tag() byte    { return TagHexlify }
func (OpHexlify) Arg() []byte  { return nil }
func (OpHexlify) String() string { return "hexlify" }
func (OpHexlify) Equal(other Op) bool { return other.Tag() == TagHexlify && other.Arg() == nil }
func (OpHexlify) Less(other Op) bool {
	if TagHexlify != other.Tag() {
		return TagHexlify < other.Tag()
	}
	return false
}
func (OpHexlify) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{TagHexlify})
}
func (OpHexlify) Apply(msg []byte) ([]byte, error) {
	if len(msg) == 0 {
		return nil, fmt.Errorf("can't hexlify an empty message")
	}
	if len(msg) > MaxMsgLength/2 {
		return nil, fmt.Errorf("message too long for hexlify")
	}
	result := []byte(hex.EncodeToString(msg))
	if len(result) > MaxResultLength {
		return nil, fmt.Errorf("result too long")
	}
	return result, nil
}

// OpReverse reverses the bytes of its message.
type OpReverse struct{}

func (OpReverse) Tag() byte    { return TagReverse }
func (OpReverse) Arg() []byte  { return nil }
func (OpReverse) String() string { return "reverse" }
func (OpReverse) Equal(other Op) bool { return other.Tag() == TagReverse && other.Arg() == nil }
func (OpReverse) Less(other Op) bool {
	if TagReverse != other.Tag() {
		return TagReverse < other.Tag()
	}
	return false
}
func (OpReverse) Serialize(ctx SerializationContext) error {
	return ctx.WriteBytes([]byte{TagReverse})
}
func (OpReverse) Apply(msg []byte) ([]byte, error) {
	if len(msg) == 0 {
		return nil, fmt.Errorf("can't reverse an empty message")
	}
	result := make([]byte, len(msg))
	for i, b := range msg {
		result[len(msg)-1-i] = b
	}
	return result, nil
}

// --- Binary ops ---

// OpAppend appends a fixed suffix to the message.
type OpAppend struct{ arg []byte }

func NewOpAppend(arg []byte) (OpAppend, error) {
	if len(arg) == 0 {
		return OpAppend{}, fmt.Errorf("OpAppend arg can't be empty")
	}
	if len(arg) > MaxResultLength {
		return OpAppend{}, fmt.Errorf("OpAppend arg too long: %d > %d", len(arg), MaxResultLength)
	}
	a := make([]byte, len(arg))
	copy(a, arg)
	return OpAppend{arg: a}, nil
}

func (o OpAppend) Tag() byte    { return TagAppend }
func (o OpAppend) Arg() []byte  { return o.arg }
func (o OpAppend) String() string { return "append " + hex.EncodeToString(o.arg) }
func (o OpAppend) Equal(other Op) bool {
	return other.Tag() == TagAppend && bytes.Equal(o.arg, other.Arg())
}
func (o OpAppend) Less(other Op) bool {
	if TagAppend != other.Tag() {
		return TagAppend < other.Tag()
	}
	return bytes.Compare(o.arg, other.Arg()) < 0
}
func (o OpAppend) Serialize(ctx SerializationContext) error {
	if err := ctx.WriteBytes([]byte{TagAppend}); err != nil {
		return err
	}
	return ctx.WriteVarBytes(o.arg)
}
func (o OpAppend) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long")
	}
	result := append(msg, o.arg...) //nolint:gocritic
	if len(result) > MaxResultLength {
		return nil, fmt.Errorf("result too long")
	}
	return result, nil
}

// OpPrepend prepends a fixed prefix to the message.
type OpPrepend struct{ arg []byte }

func NewOpPrepend(arg []byte) (OpPrepend, error) {
	if len(arg) == 0 {
		return OpPrepend{}, fmt.Errorf("OpPrepend arg can't be empty")
	}
	if len(arg) > MaxResultLength {
		return OpPrepend{}, fmt.Errorf("OpPrepend arg too long: %d > %d", len(arg), MaxResultLength)
	}
	a := make([]byte, len(arg))
	copy(a, arg)
	return OpPrepend{arg: a}, nil
}

func (o OpPrepend) Tag() byte    { return TagPrepend }
func (o OpPrepend) Arg() []byte  { return o.arg }
func (o OpPrepend) String() string { return "prepend " + hex.EncodeToString(o.arg) }
func (o OpPrepend) Equal(other Op) bool {
	return other.Tag() == TagPrepend && bytes.Equal(o.arg, other.Arg())
}
func (o OpPrepend) Less(other Op) bool {
	if TagPrepend != other.Tag() {
		return TagPrepend < other.Tag()
	}
	return bytes.Compare(o.arg, other.Arg()) < 0
}
func (o OpPrepend) Serialize(ctx SerializationContext) error {
	if err := ctx.WriteBytes([]byte{TagPrepend}); err != nil {
		return err
	}
	return ctx.WriteVarBytes(o.arg)
}
func (o OpPrepend) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, fmt.Errorf("message too long")
	}
	result := make([]byte, 0, len(o.arg)+len(msg))
	result = append(result, o.arg...)
	result = append(result, msg...)
	if len(result) > MaxResultLength {
		return nil, fmt.Errorf("result too long")
	}
	return result, nil
}

// CryptOpInterface is implemented by ops that hash a file (SHA1, RIPEMD160, SHA256).
type CryptOpInterface interface {
	Op
	DigestLength() int
	HashLibName() string
	// HashReader reads all bytes from r and returns the hash digest.
	HashReader(r interface{ Read([]byte) (int, error) }) ([]byte, error)
}
