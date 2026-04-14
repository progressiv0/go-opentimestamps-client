// Copyright (C) 2024 The OpenTimestamps developers
// SPDX-License-Identifier: LGPL-3.0-or-later

// This file exports internal prune helpers for use in the tests package.
package cmds

import "github.com/opentimestamps/go-opentimestamps-client/core"

// DiscardAttestations is the exported version of discardAttestations for tests.
func DiscardAttestations(ts *core.Timestamp, specs []string) error {
	return discardAttestations(ts, specs)
}

// DiscardSuboptimalExported is the exported version of discardSuboptimal for tests.
func DiscardSuboptimalExported(ts *core.Timestamp, kind string) {
	discardSuboptimal(ts, kind)
}

// PruneTreeExported is the exported version of pruneTree for tests.
func PruneTreeExported(ts *core.Timestamp) (prunable, changed bool) {
	return pruneTree(ts)
}

// PruneTimestampExported is the exported version for tests.
func PruneTimestampExported(ts *core.Timestamp, verifySpecs, discardSpecs []string, args *Args) error {
	if err := discardAttestations(ts, discardSpecs); err != nil {
		return err
	}
	discardSuboptimal(ts, "btc")
	discardSuboptimal(ts, "ltc")
	pruneTree(ts)
	return nil
}
