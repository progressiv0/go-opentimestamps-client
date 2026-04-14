// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package git implements OpenTimestamps git integration: ASCII-armored
// timestamps inside GPG signatures and per-file timestamp extraction.
package git

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

const (
	asciiArmorHeader = "-----BEGIN OPENTIMESTAMPS GIT TIMESTAMP-----\n\n"
	asciiArmorFooter = "-----END OPENTIMESTAMPS GIT TIMESTAMP-----\n"
)

// HashSignedCommit computes SHA256(SHA256(gitCommit) || SHA256(gpgSig)).
// This is the initial commitment used for git-commit timestamps.
func HashSignedCommit(gitCommit, gpgSig []byte) []byte {
	h1 := sha256.Sum256(gitCommit)
	h2 := sha256.Sum256(gpgSig)
	combined := append(h1[:], h2[:]...)
	result := sha256.Sum256(combined)
	return result[:]
}

// WriteAsciiArmored serializes timestamp in base64 with version headers into w,
// wrapped in ASCII armor.
func WriteAsciiArmored(ts *core.Timestamp, w io.Writer, minorVersion int) error {
	ctx := core.NewBytesSerializationContext()
	if err := ts.Serialize(ctx); err != nil {
		return err
	}
	serialized := ctx.GetBytes()

	header := []byte{0x01, byte(minorVersion)} // major=1, minor=minorVersion
	payload := append(header, serialized...)

	if _, err := fmt.Fprint(w, asciiArmorHeader); err != nil {
		return err
	}

	encoded := base64.StdEncoding.EncodeToString(payload)
	for len(encoded) > 0 {
		chunk := encoded
		if len(chunk) > 64 {
			chunk = encoded[:64]
			encoded = encoded[64:]
		} else {
			encoded = ""
		}
		if _, err := fmt.Fprintln(w, chunk); err != nil {
			return err
		}
	}

	_, err := fmt.Fprint(w, asciiArmorFooter)
	return err
}

// DeserializeAsciiArmoredTimestamp extracts and deserializes the OpenTimestamps
// ASCII-armored timestamp embedded in gpgSig (after the PGP signature).
//
// Returns (major, minor, timestamp, nil) on success.
// Returns (0, 0, nil, nil) if no timestamp is found (non-error).
// Returns (0, 0, nil, err) on parse failure.
func DeserializeAsciiArmoredTimestamp(gitCommit, gpgSig []byte) (major, minor int, ts *core.Timestamp, err error) {
	headerBytes := []byte(asciiArmorHeader)
	footerBytes := []byte("\n" + asciiArmorFooter)

	stampStart := bytes.Index(gpgSig, headerBytes)
	if stampStart == -1 {
		return 0, 0, nil, nil // not found
	}

	stampEnd := bytes.Index(gpgSig, footerBytes)
	if stampEnd == -1 {
		return 0, 0, nil, nil
	}

	b64Data := gpgSig[stampStart+len(headerBytes) : stampEnd]
	// Remove line breaks from base64 data
	b64Data = bytes.ReplaceAll(b64Data, []byte("\n"), []byte(""))
	b64Data = bytes.ReplaceAll(b64Data, []byte("\r"), []byte(""))

	// The initial commitment is over gpgSig[0:stampStart] (everything before the OTS header)
	initialMsg := HashSignedCommit(gitCommit, gpgSig[0:stampStart])

	decoded, decErr := base64.StdEncoding.DecodeString(string(b64Data))
	if decErr != nil {
		log.Printf("bad timestamp: %s", decErr)
		return 0, 0, nil, fmt.Errorf("bad timestamp base64: %w", decErr)
	}

	if len(decoded) < 2 {
		return 0, 0, nil, fmt.Errorf("timestamp too short")
	}

	maj := int(decoded[0])
	min := int(decoded[1])

	if maj != 1 {
		return 0, 0, nil, fmt.Errorf("can't verify timestamp; major version %d not known", maj)
	}

	log.Printf("Git timestamp is version %d.%d", maj, min)

	ctx := core.NewBytesDeserializationContext(decoded[2:])
	timestamp, deserErr := core.DeserializeTimestamp(ctx, initialMsg, 256)
	if deserErr != nil {
		return 0, 0, nil, fmt.Errorf("bad timestamp: %w", deserErr)
	}

	return maj, min, timestamp, nil
}

// ExtractSigFromGitCommit parses a signed git commit object and separates the
// unsigned commit data from the GPG signature.
//
// In a signed git commit, the signature is embedded as:
//
//	gpgsig -----BEGIN PGP SIGNATURE-----
//	 <base64 lines with leading space>
//	 -----END PGP SIGNATURE-----
//
// Lines with a leading space are continuation lines of the signature.
func ExtractSigFromGitCommit(signedGitCommit []byte) (unsignedCommit, gpgSig []byte) {
	var unsignedLines [][]byte
	var sigLines [][]byte

	foundSig := false
	sigDone := false

	for _, line := range bytes.Split(signedGitCommit, []byte("\n")) {
		if foundSig && sigDone {
			unsignedLines = append(unsignedLines, line)
		} else if foundSig && !sigDone {
			if len(line) > 0 {
				// Continuation line: strip leading space
				sigLines = append(sigLines, line[1:])
			} else {
				unsignedLines = append(unsignedLines, line)
				sigDone = true
			}
		} else if bytes.HasPrefix(line, []byte("gpgsig ")) {
			foundSig = true
			sigLines = append(sigLines, line[len("gpgsig "):])
		} else {
			unsignedLines = append(unsignedLines, line)
		}
	}

	unsigned := bytes.Join(unsignedLines, []byte("\n"))
	sig := bytes.Join(sigLines, []byte("\n"))
	sig = append(sig, '\n')
	return unsigned, sig
}
