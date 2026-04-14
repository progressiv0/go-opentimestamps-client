// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// Port of otsclient/tests/test_git.py
// SPDX-License-Identifier: LGPL-3.0-or-later

package tests

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/opentimestamps/go-opentimestamps-client/git"
)

// hashSignedCommitOld is the old OpSHA256-based implementation, reproduced here
// to verify the new one matches.  In Python this raised MsgValueError for
// messages > 4096 bytes; in Go we just verify the output is identical for
// short inputs.
func hashSignedCommitOld(gitCommit, gpgSig []byte) []byte {
	h1 := sha256.Sum256(gitCommit)
	h2 := sha256.Sum256(gpgSig)
	combined := append(h1[:], h2[:]...)
	result := sha256.Sum256(combined)
	return result[:]
}

func TestHashSignedCommit(t *testing.T) {
	// The new implementation must match the old one for all message sizes.
	for i := 0; i < 1000; i++ {
		commitData := make([]byte, i)
		sigData := make([]byte, i)
		rand.Read(commitData)
		rand.Read(sigData)

		got := git.HashSignedCommit(commitData, sigData)
		want := hashSignedCommitOld(commitData, sigData)
		if !bytes.Equal(got, want) {
			t.Errorf("i=%d: HashSignedCommit mismatch\n  got:  %x\n  want: %x", i, got, want)
		}
	}

	// Empty inputs
	got := git.HashSignedCommit([]byte{}, []byte{})
	want := hashSignedCommitOld([]byte{}, []byte{})
	if !bytes.Equal(got, want) {
		t.Errorf("empty input mismatch: got %x, want %x", got, want)
	}

	// Large inputs (> 4096 bytes) — the new version must NOT panic
	large := make([]byte, 4097)
	rand.Read(large)
	result := git.HashSignedCommit(large, large)
	if len(result) != 32 {
		t.Errorf("expected 32-byte result for large input, got %d bytes", len(result))
	}
}

func TestExtractSigFromGitCommit(t *testing.T) {
	// Synthesize a minimal signed git commit
	signed := []byte(
		"tree abc123\n" +
			"author Alice <alice@example.com>\n" +
			"gpgsig -----BEGIN PGP SIGNATURE-----\n" +
			" \n" +
			" iQEcBAABCAAG...\n" +
			" =abc=\n" +
			" -----END PGP SIGNATURE-----\n" +
			"\n" +
			"initial commit\n",
	)

	unsigned, sig := git.ExtractSigFromGitCommit(signed)

	if !bytes.Contains(unsigned, []byte("initial commit")) {
		t.Error("unsigned commit should contain the commit message")
	}
	if bytes.Contains(unsigned, []byte("gpgsig")) {
		t.Error("unsigned commit should not contain gpgsig")
	}
	if !bytes.Contains(sig, []byte("-----BEGIN PGP SIGNATURE-----")) {
		t.Errorf("sig should contain PGP header, got: %q", sig)
	}
}
