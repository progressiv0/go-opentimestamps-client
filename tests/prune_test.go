// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// Port of otsclient/tests/test_prune.py
// SPDX-License-Identifier: LGPL-3.0-or-later

package tests

import (
	"testing"

	"github.com/opentimestamps/go-opentimestamps-client/cmds"
	"github.com/opentimestamps/go-opentimestamps-client/core"
)

func mustAppend(t *testing.T, ts *core.Timestamp, arg []byte) *core.Timestamp {
	t.Helper()
	op, err := core.NewOpAppend(arg)
	if err != nil {
		t.Fatalf("NewOpAppend: %s", err)
	}
	return ts.Ops.Add(op)
}

func TestDiscardAttestations(t *testing.T) {
	root := core.MustNewTimestamp([]byte{})
	t1 := mustAppend(t, root, []byte{0x01})
	t2 := mustAppend(t, root, []byte{0x02})

	root.AddAttestation(&core.UnknownAttestation_ForTest{})
	t1.AddAttestation(&core.BitcoinBlockHeaderAttestation{Height: 1})
	t2.AddAttestation(&core.PendingAttestation{URI: "https://c2.example.com"})
	t2.AddAttestation(&core.PendingAttestation{URI: "https://c1.example.com"})

	if err := cmds.DiscardAttestations(root, []string{"unknown", "pending:https://c1.example.com"}); err != nil {
		t.Fatal(err)
	}

	// root should have no attestations
	if len(root.Attestations) != 0 {
		t.Errorf("root should have no attestations, got %d", len(root.Attestations))
	}
	// t1 should still have Bitcoin
	if len(t1.Attestations) != 1 {
		t.Errorf("t1 should have 1 attestation, got %d", len(t1.Attestations))
	}
	// t2 should still have c2 but not c1
	if len(t2.Attestations) != 1 {
		t.Errorf("t2 should have 1 attestation, got %d", len(t2.Attestations))
	}
	if p, ok := t2.Attestations[0].(*core.PendingAttestation); !ok || p.URI != "https://c2.example.com" {
		t.Errorf("t2 should have pending c2, got %v", t2.Attestations)
	}
}

func TestDiscardSuboptimal(t *testing.T) {
	root := core.MustNewTimestamp([]byte{})
	t1 := mustAppend(t, root, []byte{0x01})
	t2 := mustAppend(t, root, []byte{0x02})
	t3 := mustAppend(t, root, []byte{0x03, 0x03})
	t4 := mustAppend(t, root, []byte{0x04})

	t1.AddAttestation(&core.BitcoinBlockHeaderAttestation{Height: 2})
	t2.AddAttestation(&core.BitcoinBlockHeaderAttestation{Height: 1})
	t3.AddAttestation(&core.LitecoinBlockHeaderAttestation{Height: 1})
	t4.AddAttestation(&core.LitecoinBlockHeaderAttestation{Height: 1})

	cmds.DiscardSuboptimalExported(root, "btc")
	cmds.DiscardSuboptimalExported(root, "ltc")

	// Only t2 (height 1) should remain for Bitcoin
	if len(t1.Attestations) != 0 {
		t.Errorf("t1 should have no Bitcoin attestation (height 2 > 1)")
	}
	if len(t2.Attestations) != 1 {
		t.Errorf("t2 should keep its Bitcoin attestation (height 1)")
	}

	// For Litecoin same height: t3 has longer arg (2 bytes) so depth is greater;
	// t4 (1 byte arg) is shallower → t4 wins.
	// (Matches Python behavior: depth counts op bytes, smaller depth wins)
	if len(t4.Attestations) != 1 {
		t.Errorf("t4 should keep its Litecoin attestation (shallower depth)")
	}
}

func TestPruneTree(t *testing.T) {
	// Empty timestamp is prunable
	ts := core.MustNewTimestamp([]byte{})
	empty, changed := cmds.PruneTreeExported(ts)
	if !empty {
		t.Error("empty timestamp should be prunable")
	}
	if changed {
		t.Error("unchanged timestamp should not report changed")
	}

	// Add two children; one has an attestation, one does not
	t1 := mustAppend(t, ts, []byte{0x01})
	mustAppend(t, ts, []byte{0x02}) // t2 - empty, should be pruned

	t1.AddAttestation(&core.PendingAttestation{URI: "https://c.example.com"})

	empty, changed = cmds.PruneTreeExported(ts)
	if empty {
		t.Error("timestamp with one attestation should not be prunable")
	}
	if !changed {
		t.Error("pruning the empty branch should report changed")
	}
	if ts.Ops.Len() != 1 {
		t.Errorf("expected 1 remaining op, got %d", ts.Ops.Len())
	}

	// Running again should be idempotent
	_, changed = cmds.PruneTreeExported(ts)
	if changed {
		t.Error("second prune on already-pruned tree should not report changed")
	}
}

func TestPruningTimestamp(t *testing.T) {
	root := core.MustNewTimestamp([]byte{})
	t1 := mustAppend(t, root, []byte{0x01})
	t2 := mustAppend(t, root, []byte{0x02})
	t3 := mustAppend(t, root, []byte{0x03})
	t21 := mustAppend(t, t2, []byte{0x02})
	t31 := mustAppend(t, t3, []byte{0x03})

	t1.AddAttestation(&core.PendingAttestation{URI: "https://c1.example.com"})
	t2.AddAttestation(&core.PendingAttestation{URI: "https://c2.example.com"})
	t3.AddAttestation(&core.PendingAttestation{URI: "https://c3.example.com"})
	t21.AddAttestation(&core.BitcoinBlockHeaderAttestation{Height: 2})
	t31.AddAttestation(&core.BitcoinBlockHeaderAttestation{Height: 1})

	// Prune: discard pending, keep Bitcoin (no verify)
	if err := cmds.PruneTimestampExported(root, nil, []string{"pending:*"}, nil); err != nil {
		t.Fatal(err)
	}

	// After pruning pending:* and discarding suboptimal Bitcoin (height 1 wins):
	// t1 branch should be gone (only had pending)
	// t2 branch should be gone (Bitcoin height=2 is suboptimal)
	// t3 -> t31 branch should remain (Bitcoin height=1 is optimal)
	if root.Ops.Len() != 1 {
		t.Errorf("expected 1 remaining branch, got %d", root.Ops.Len())
	}
}
