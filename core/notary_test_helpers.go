// Copyright (C) 2024 The OpenTimestamps developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package core

import "bytes"

// UnknownAttestation_ForTest is a helper for unit tests that need an
// UnknownAttestation instance without constructing one from bytes.
type UnknownAttestation_ForTest struct{}

var unknownTestTag = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}

func (a *UnknownAttestation_ForTest) TagBytes() []byte { return unknownTestTag }
func (a *UnknownAttestation_ForTest) Serialize(ctx SerializationContext) error {
	return serializeAttestationWith(ctx, unknownTestTag, []byte{})
}
func (a *UnknownAttestation_ForTest) Equal(other TimeAttestation) bool {
	_, ok := other.(*UnknownAttestation_ForTest)
	return ok
}
func (a *UnknownAttestation_ForTest) Less(other TimeAttestation) bool {
	return bytes.Compare(unknownTestTag, other.TagBytes()) < 0
}
func (a *UnknownAttestation_ForTest) String() string { return "UnknownAttestation(test)" }
