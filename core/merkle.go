// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import "fmt"

// CatSHA256 concatenates two timestamps (left ++ right) and SHA256s the result.
// The output timestamp commits to both left.Msg and right.Msg.
func CatSHA256(left, right *Timestamp) (*Timestamp, error) {
	return catThenUnaryOp(OpSHA256{}, left, right)
}

// CatSHA256d concatenates two timestamps and double-SHA256s the result.
func CatSHA256d(left, right *Timestamp) (*Timestamp, error) {
	sha256Stamp, err := CatSHA256(left, right)
	if err != nil {
		return nil, err
	}
	return sha256Stamp.Ops.Add(OpSHA256{}), nil
}

// catThenUnaryOp concatenates left and right, then applies unaryOp.
// Mirrors the Python implementation exactly, including the shared-node trick.
func catThenUnaryOp(unaryOp Op, left, right *Timestamp) (*Timestamp, error) {
	appendOp, err := NewOpAppend(right.Msg)
	if err != nil {
		return nil, fmt.Errorf("catThenUnaryOp: %w", err)
	}
	prependOp, err := NewOpPrepend(left.Msg)
	if err != nil {
		return nil, fmt.Errorf("catThenUnaryOp: %w", err)
	}

	leftAppendStamp := left.Ops.Add(appendOp)
	rightPrependStamp := right.Ops.Add(prependOp)

	// Both paths produce the same concatenated message, so we unify them.
	left.Ops.Set(appendOp, rightPrependStamp)
	_ = leftAppendStamp

	return rightPrependStamp.Ops.Add(unaryOp), nil
}

// MakeMerkleTree merges a list of timestamps into a merkle tree, returning
// the tip timestamp. Uses a merkle-mountain-range style algorithm, identical
// to the Python implementation.
//
// The list must have at least one element.
func MakeMerkleTree(timestamps []*Timestamp) (*Timestamp, error) {
	if len(timestamps) == 0 {
		return nil, fmt.Errorf("need at least one timestamp")
	}

	stamps := make([]*Timestamp, len(timestamps))
	copy(stamps, timestamps)

	for len(stamps) > 1 {
		next := make([]*Timestamp, 0, (len(stamps)+1)/2)
		i := 0
		for i < len(stamps)-1 {
			merged, err := CatSHA256(stamps[i], stamps[i+1])
			if err != nil {
				return nil, err
			}
			next = append(next, merged)
			i += 2
		}
		if i < len(stamps) {
			next = append(next, stamps[i])
		}
		stamps = next
	}

	return stamps[0], nil
}
