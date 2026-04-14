// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package cmds

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

// VerifyCommand verifies a .ots file against the original file (or a hex digest).
func VerifyCommand(args *Args, timestampPath, targetPath, hexDigest string) error {
	f, err := os.Open(timestampPath)
	if err != nil {
		return fmt.Errorf("could not open timestamp file %q: %w", timestampPath, err)
	}
	defer f.Close()

	ctx := core.NewStreamDeserializationContext(f)
	dt, err := core.DeserializeDetachedTimestampFile(ctx)
	if err != nil {
		return fmt.Errorf("invalid timestamp file %q: %w", timestampPath, err)
	}

	if hexDigest != "" {
		digest, err := hex.DecodeString(hexDigest)
		if err != nil {
			return fmt.Errorf("digest must be hexadecimal")
		}
		if !bytes.Equal(digest, dt.FileDigest()) {
			return fmt.Errorf("digest provided does not match digest in timestamp, %x (%s)",
				dt.FileDigest(), dt.FileHashOp.HashLibName())
		}
	} else {
		if targetPath == "" {
			// Infer target from timestamp filename
			if !strings.HasSuffix(timestampPath, ".ots") {
				return fmt.Errorf("timestamp filename does not end in .ots")
			}
			targetPath = timestampPath[:len(timestampPath)-4]
		}

		tf, err := os.Open(targetPath)
		if err != nil {
			return fmt.Errorf("could not open target: %w", err)
		}
		defer tf.Close()

		actualDigest, err := dt.FileHashOp.HashReader(tf)
		if err != nil {
			return fmt.Errorf("could not hash target file: %w", err)
		}

		if !bytes.Equal(actualDigest, dt.FileDigest()) {
			return fmt.Errorf("file does not match original!")
		}
	}

	if !VerifyTimestamp(dt.Timestamp, args) {
		return fmt.Errorf("timestamp verification failed")
	}
	return nil
}

// VerifyTimestamp attempts to verify a timestamp against the Bitcoin blockchain.
// Returns true if at least one Bitcoin attestation verifies successfully.
func VerifyTimestamp(timestamp *core.Timestamp, args *Args) bool {
	// Clear calendar URLs so UpgradeTimestamp queries the whitelist
	savedURLs := args.CalendarURLs
	args.CalendarURLs = []string{}
	UpgradeTimestamp(timestamp, args) //nolint:errcheck
	args.CalendarURLs = savedURLs

	// Sort attestations by block height (lowest first)
	pairs := timestamp.AllAttestations()
	sort.Slice(pairs, func(i, j int) bool {
		ai, ok1 := pairs[i].Attestation.(*core.BitcoinBlockHeaderAttestation)
		aj, ok2 := pairs[j].Attestation.(*core.BitcoinBlockHeaderAttestation)
		if ok1 && ok2 {
			return ai.Height < aj.Height
		}
		if ok1 {
			return true
		}
		return !ok2 && pairs[i].Attestation.Less(pairs[j].Attestation)
	})

	good := false
	for _, pair := range pairs {
		switch att := pair.Attestation.(type) {
		case *core.PendingAttestation:
			// Already handled by UpgradeTimestamp
		case *core.BitcoinBlockHeaderAttestation:
			if !args.UseBitcoin {
				logWarning("Not checking Bitcoin attestation; Bitcoin disabled")
				logInfo(args, "To verify manually, check that Bitcoin block %d has merkleroot %x",
					att.Height, reverseForDisplay(pair.Msg))
				continue
			}

			proxy, err := args.SetupBitcoin()
			if err != nil {
				logWarning("Could not connect to local Bitcoin node: %s", err)
				continue
			}

			blockCount, err := proxy.GetBlockCount()
			if err != nil {
				logWarning("Could not get block count: %s", err)
				continue
			}

			blockHashLE, err := proxy.GetBlockHash(int64(att.Height))
			if err != nil {
				logWarning("Bitcoin block height %d not found; %d is highest known block",
					att.Height, blockCount)
				continue
			}

			header, err := proxy.GetBlockHeader(blockHashLE)
			if err != nil {
				logWarning("Could not get block header: %s", err)
				continue
			}

			merkleRootLE, err := header.MerkleRootLE()
			if err != nil {
				logWarning("Could not parse merkle root: %s", err)
				continue
			}

			attestedTime, verifyErr := att.VerifyAgainstMerkleRoot(pair.Msg, merkleRootLE, header.Time)
			if verifyErr != nil {
				logWarning("Bitcoin verification failed: %s", verifyErr)
				continue
			}

			logInfo(args, "Success! Bitcoin block %d attests existence as of %s",
				att.Height,
				time.Unix(attestedTime, 0).UTC().Format("2006-01-02 MST"))
			good = true
			// One Bitcoin attestation is enough
			return good
		}
	}
	return good
}

func reverseForDisplay(b []byte) []byte {
	r := make([]byte, len(b))
	for i, v := range b {
		r[len(b)-1-i] = v
	}
	return r
}
