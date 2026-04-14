// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package cmds

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

// InfoCommand displays information about a .ots timestamp file.
func InfoCommand(args *Args, timestampPath string) error {
	f, err := os.Open(timestampPath)
	if err != nil {
		return fmt.Errorf("could not open %q: %w", timestampPath, err)
	}
	defer f.Close()

	ctx := core.NewStreamDeserializationContext(f)
	dt, err := core.DeserializeDetachedTimestampFile(ctx)
	if err != nil {
		return fmt.Errorf("invalid timestamp file %q: %w", timestampPath, err)
	}

	fmt.Printf("File %s hash: %s\n",
		dt.FileHashOp.HashLibName(),
		hex.EncodeToString(dt.FileDigest()))

	fmt.Println("Timestamp:")
	fmt.Print(dt.Timestamp.StrTree(0, args.Verbosity))

	return nil
}
