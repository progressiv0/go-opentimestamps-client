// Copyright (C) 2024 The OpenTimestamps developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import "golang.org/x/crypto/sha3"

// keccak256 computes the Keccak-256 (legacy, pre-standardization) hash.
func keccak256(msg []byte) ([]byte, error) {
	h := sha3.NewLegacyKeccak256()
	h.Write(msg)
	return h.Sum(nil), nil
}
