// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package cmds

import (
	"fmt"
	"os"
	"strings"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

// AttestationSpec describes which attestations to verify or discard.
type AttestationSpec struct {
	Bitcoin    bool
	Litecoin   bool
	Unknown    bool
	PendingAll bool
	PendingURI string // non-empty: discard/verify only this URI
}

// PruneCommand prunes a .ots timestamp file.
func PruneCommand(args *Args, timestampPath string, verifySpecs, discardSpecs []string, noVerify bool) error {
	f, err := os.Open(timestampPath)
	if err != nil {
		return fmt.Errorf("could not open %q: %w", timestampPath, err)
	}
	defer f.Close()

	ctx := core.NewStreamDeserializationContext(f)
	dt, err := core.DeserializeDetachedTimestampFile(ctx)
	f.Close()
	if err != nil {
		return fmt.Errorf("invalid timestamp file %q: %w", timestampPath, err)
	}

	// Parse verify specs (default: btc)
	var toVerify []string
	if !noVerify {
		if len(verifySpecs) == 0 {
			toVerify = []string{"btc"}
		} else {
			toVerify = verifySpecs
		}
	}

	// Parse discard specs (default: pending:*)
	var toDiscard []string
	if len(discardSpecs) == 0 {
		toDiscard = []string{"pending:*"}
	} else {
		toDiscard = discardSpecs
	}

	// Verify attestations first
	if err := verifyAllAttestations(dt.Timestamp, toVerify, args); err != nil {
		return err
	}

	// Discard attestations
	if err := discardAttestations(dt.Timestamp, toDiscard); err != nil {
		return err
	}

	// Remove suboptimal Bitcoin/Litecoin attestations
	discardSuboptimal(dt.Timestamp, "btc")
	discardSuboptimal(dt.Timestamp, "ltc")

	// Prune empty branches
	empty, changed := pruneTree(dt.Timestamp)

	if empty {
		return fmt.Errorf("all attestations have been discarded")
	}
	if !changed {
		return fmt.Errorf("nothing has been discarded")
	}

	// Save
	backupPath := timestampPath + ".bak"
	if _, err := os.Stat(backupPath); err == nil {
		return fmt.Errorf("could not backup timestamp: %q already exists", backupPath)
	}
	if err := os.Rename(timestampPath, backupPath); err != nil {
		return fmt.Errorf("could not backup timestamp: %w", err)
	}

	out, err := os.OpenFile(timestampPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("could not write pruned timestamp: %w", err)
	}
	defer out.Close()

	wctx := core.NewStreamSerializationContext(out)
	if err := dt.Serialize(wctx); err != nil {
		return fmt.Errorf("could not serialize pruned timestamp: %w", err)
	}

	logInfo(args, "Success! Timestamp pruned")
	return nil
}

// verifyAllAttestations verifies that specific attestation types are valid
// against the Bitcoin blockchain.
func verifyAllAttestations(ts *core.Timestamp, specs []string, args *Args) error {
	for _, pair := range ts.AllAttestations() {
		for _, spec := range specs {
			if spec == "btc" {
				att, ok := pair.Attestation.(*core.BitcoinBlockHeaderAttestation)
				if !ok {
					continue
				}
				if !args.UseBitcoin {
					return fmt.Errorf("bitcoin disabled, could not check attestations")
				}
				proxy, err := args.SetupBitcoin()
				if err != nil {
					return fmt.Errorf("could not connect to Bitcoin node: %w", err)
				}
				blockCount, _ := proxy.GetBlockCount()
				blockHashLE, err := proxy.GetBlockHash(int64(att.Height))
				if err != nil {
					return fmt.Errorf("bitcoin block height %d not found; %d is highest known block",
						att.Height, blockCount)
				}
				header, err := proxy.GetBlockHeader(blockHashLE)
				if err != nil {
					return fmt.Errorf("could not get block header: %w", err)
				}
				merkleRootLE, err := header.MerkleRootLE()
				if err != nil {
					return fmt.Errorf("could not parse merkle root: %w", err)
				}
				if _, err := att.VerifyAgainstMerkleRoot(pair.Msg, merkleRootLE, header.Time); err != nil {
					return fmt.Errorf("bitcoin verification failed: %w", err)
				}
			} else {
				return fmt.Errorf("verification with %q not supported", spec)
			}
		}
	}
	return nil
}

// discardAttestations removes attestations matching the given specs.
func discardAttestations(ts *core.Timestamp, specs []string) error {
	for _, spec := range specs {
		if err := discardAttestationsFromNode(ts, spec); err != nil {
			return err
		}
	}
	return nil
}

func discardAttestationsFromNode(ts *core.Timestamp, spec string) error {
	var toRemove []core.TimeAttestation
	for _, att := range ts.Attestations {
		if matchesSpec(att, spec) {
			toRemove = append(toRemove, att)
		}
	}
	for _, att := range toRemove {
		ts.RemoveAttestation(att)
	}
	for _, e := range ts.Ops.Entries() {
		if err := discardAttestationsFromNode(e.Stamp, spec); err != nil {
			return err
		}
	}
	return nil
}

func matchesSpec(att core.TimeAttestation, spec string) bool {
	switch {
	case spec == "btc":
		_, ok := att.(*core.BitcoinBlockHeaderAttestation)
		return ok
	case spec == "ltc":
		_, ok := att.(*core.LitecoinBlockHeaderAttestation)
		return ok
	case spec == "unknown":
		_, ok := att.(*core.UnknownAttestation)
		return ok
	case spec == "pending:*":
		_, ok := att.(*core.PendingAttestation)
		return ok
	case strings.HasPrefix(spec, "pending:"):
		p, ok := att.(*core.PendingAttestation)
		return ok && p.URI == spec[8:]
	}
	return false
}

// discardSuboptimal removes suboptimal Bitcoin or Litecoin attestations,
// keeping only the one with the lowest block height at the shallowest depth.
func discardSuboptimal(ts *core.Timestamp, kind string) {
	type candidate struct {
		att   core.TimeAttestation
		node  *core.Timestamp
		depth int
	}

	var opt *candidate

	var walk func(node *core.Timestamp, depth int)
	walk = func(node *core.Timestamp, depth int) {
		for _, e := range node.Ops.Entries() {
			opLen := len(e.GetOp().Arg())
			if opLen == 0 {
				opLen = 0
			}
			walk(e.Stamp, depth+1+opLen)
		}

		for _, att := range node.Attestations {
			var matches bool
			switch kind {
			case "btc":
				_, matches = att.(*core.BitcoinBlockHeaderAttestation)
			case "ltc":
				_, matches = att.(*core.LitecoinBlockHeaderAttestation)
			}
			if !matches {
				continue
			}

			if opt == nil {
				opt = &candidate{att: att, node: node, depth: depth}
				continue
			}

			if att.Less(opt.att) {
				// new is "better" (lower height = earlier)
				opt.node.RemoveAttestation(opt.att)
				opt = &candidate{att: att, node: node, depth: depth}
			} else if opt.att.Less(att) {
				// existing is better
				node.RemoveAttestation(att)
			} else {
				// same attestation value; prefer shallower
				if depth < opt.depth {
					opt.node.RemoveAttestation(opt.att)
					opt = &candidate{att: att, node: node, depth: depth}
				} else {
					node.RemoveAttestation(att)
				}
			}
		}
	}

	walk(ts, 0)
}

// pruneTree removes branches that have no attestations.
// Returns (prunable, changed): prunable means this node has no attestations,
// changed means something was removed.
func pruneTree(ts *core.Timestamp) (prunable, changed bool) {
	prunable = len(ts.Attestations) == 0

	for _, e := range ts.Ops.Entries() {
		childPrunable, childChanged := pruneTree(e.Stamp)
		if childChanged || childPrunable {
			changed = true
		}
		if childPrunable {
			ts.Ops.Delete(e.GetOp())
		} else {
			prunable = false
		}
	}

	return prunable, changed
}
