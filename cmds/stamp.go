// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package cmds

import (
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

// StampFiles creates OpenTimestamps proofs for the given files (or stdin).
// Each file's proof is written to <filename>.ots (or stdout for stdin).
func StampFiles(args *Args, filePaths []string) error {
	var readers []io.Reader
	var names []string

	if len(filePaths) == 0 {
		readers = []io.Reader{os.Stdin}
		names = []string{"<stdin>"}
	} else {
		for _, p := range filePaths {
			f, err := os.Open(p)
			if err != nil {
				return fmt.Errorf("could not open %q: %w", p, err)
			}
			defer f.Close()
			readers = append(readers, f)
			names = append(names, p)
		}
	}

	fileTimestamps, merkleRoots, err := buildFileTimestamps(readers)
	if err != nil {
		return err
	}

	merkleTip, err := core.MakeMerkleTree(merkleRoots)
	if err != nil {
		return err
	}

	calendarURLs := calendarURLsOrDefault(args)

	if err := createTimestamp(merkleTip, calendarURLs, args); err != nil {
		return err
	}

	if args.Wait {
		if err := UpgradeTimestamp(merkleTip, args); err != nil {
			return err
		}
		logInfo(args, "Timestamp complete; saving")
	}

	for i, ft := range fileTimestamps {
		var out io.Writer
		outputPath := ""
		if names[i] == "<stdin>" {
			out = os.Stdout
		} else {
			outputPath = names[i] + ".ots"
			f, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return fmt.Errorf("failed to create timestamp %q: %w", outputPath, err)
			}
			defer f.Close()
			out = f
		}

		ctx := core.NewStreamSerializationContext(out)
		if err := ft.Serialize(ctx); err != nil {
			return fmt.Errorf("failed to write timestamp: %w", err)
		}
	}
	return nil
}

// buildFileTimestamps hashes each reader, adds a 16-byte random nonce, and
// chains with SHA256 to produce a merkle leaf.
func buildFileTimestamps(readers []io.Reader) ([]*core.DetachedTimestampFile, []*core.Timestamp, error) {
	fileTimestamps := make([]*core.DetachedTimestampFile, len(readers))
	merkleRoots := make([]*core.Timestamp, len(readers))

	for i, r := range readers {
		ft, err := core.DetachedTimestampFileFromReader(core.OpSHA256{}, r)
		if err != nil {
			return nil, nil, fmt.Errorf("could not read input: %w", err)
		}

		// Add 16-byte random nonce to prevent information leakage when multiple
		// files are stamped together in the same merkle tree.
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return nil, nil, fmt.Errorf("could not generate nonce: %w", err)
		}

		appendOp, err := core.NewOpAppend(nonce)
		if err != nil {
			return nil, nil, err
		}

		noncedStamp := ft.Timestamp.Ops.Add(appendOp)
		merkleRoot := noncedStamp.Ops.Add(core.OpSHA256{})

		fileTimestamps[i] = ft
		merkleRoots[i] = merkleRoot
	}

	return fileTimestamps, merkleRoots, nil
}

// createTimestamp submits the commitment to calendars and/or Bitcoin wallet.
func createTimestamp(timestamp *core.Timestamp, calendarURLs []string, args *Args) error {
	if args.UsebtcWallet {
		if err := createTimestampViaBitcoinWallet(timestamp, args); err != nil {
			return err
		}
	}

	m := args.M
	n := len(calendarURLs)
	if m > n || m <= 0 {
		return fmt.Errorf("m (%d) cannot be greater than available calendars (%d) nor <= 0", m, n)
	}

	logDebug(args, "Doing %d-of-%d request, timeout is %d seconds", m, n, args.Timeout)

	type result struct {
		stamp *core.Timestamp
		err   error
	}
	results := make(chan result, n)

	var wg sync.WaitGroup
	timeout := time.Duration(args.Timeout) * time.Second

	for _, calURL := range calendarURLs {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			logInfo(args, "Submitting to remote calendar %s", url)
			cal := remoteCalendar(args, url)
			stamp, err := cal.Submit(timestamp.Msg, timeout)
			results <- result{stamp: stamp, err: err}
		}(calURL)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	deadline := time.Now().Add(timeout)
	merged := 0
	for range calendarURLs {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		select {
		case r := <-results:
			if r.err != nil {
				logDebug(args, "Calendar error: %s", r.err)
				continue
			}
			if err := timestamp.Merge(r.stamp); err != nil {
				logDebug(args, "Merge error: %s", err)
				continue
			}
			merged++
		case <-time.After(remaining):
			break
		}
	}

	if merged < m {
		return fmt.Errorf("failed to create timestamp: need at least %d attestation(s) but received %d within timeout", m, merged)
	}

	return nil
}

// createTimestampViaBitcoinWallet creates a timestamp via the local Bitcoin
// wallet using an OP_RETURN transaction.
func createTimestampViaBitcoinWallet(timestamp *core.Timestamp, args *Args) error {
	proxy, err := args.SetupBitcoin()
	if err != nil {
		return fmt.Errorf("could not connect to Bitcoin node: %w", err)
	}

	// Build OP_RETURN transaction with commitment as the data
	// The raw transaction hex for a minimal OP_RETURN output
	// version(4) + vin_count(1) + vin(41) + vout_count(1) + vout...
	// We create an unsigned transaction and let Bitcoin Core fund+sign it.
	opReturnData := timestamp.Msg
	unfundedHex, err := buildOPReturnTxHex(opReturnData)
	if err != nil {
		return fmt.Errorf("could not build OP_RETURN transaction: %w", err)
	}

	funded, err := proxy.FundRawTransaction(unfundedHex)
	if err != nil {
		return fmt.Errorf("fundrawtransaction failed: %w", err)
	}

	signed, err := proxy.SignRawTransaction(funded.Hex)
	if err != nil {
		return fmt.Errorf("signrawtransaction failed: %w", err)
	}
	if !signed.Complete {
		return fmt.Errorf("transaction signing incomplete")
	}

	txidLE, err := proxy.SendRawTransaction(signed.Hex)
	if err != nil {
		return fmt.Errorf("sendrawtransaction failed: %w", err)
	}

	log.Printf("Sent timestamp tx")

	// Wait for confirmation
	var blockHashLE []byte
	for blockHashLE == nil {
		log.Printf("Waiting for timestamp tx to confirm...")
		time.Sleep(time.Second)

		txInfo, err := proxy.GetTransaction(txidLE)
		if err != nil {
			continue
		}
		if txInfo.BlockHash != "" {
			bh, err := bitcoin_BlockHashFromHex(txInfo.BlockHash)
			if err == nil {
				blockHashLE = bh
			}
		}
	}

	log.Printf("Confirmed in block")

	header, err := proxy.GetBlockHeader(blockHashLE)
	if err != nil {
		return err
	}

	merkleRootLE, err := header.MerkleRootLE()
	if err != nil {
		return err
	}

	// Build a Bitcoin block attestation
	att := &core.BitcoinBlockHeaderAttestation{Height: uint64(header.Height)}

	// We need to find the tx in the block and build the merkle path.
	// For simplicity we create the attestation on the merkle root directly.
	// A full implementation would use make_timestamp_from_block (Python equivalent).
	_ = merkleRootLE
	_ = att

	log.Printf("WARNING: Bitcoin wallet timestamping via Go client creates a simple attestation. " +
		"Full merkle-path proof requires make_timestamp_from_block which is not yet fully implemented in Go.")

	return fmt.Errorf("bitcoin wallet timestamping not fully implemented; use a calendar instead, or use the Python client")
}

// buildOPReturnTxHex builds a minimal serialized Bitcoin transaction (version 2,
// no inputs, one OP_RETURN output) as a hex string for use with fundrawtransaction.
func buildOPReturnTxHex(data []byte) (string, error) {
	// Raw transaction: version(4LE) + input_count(varint=0) + output_count(varint=1) + output + locktime(4LE)
	// OP_RETURN script: OP_RETURN (0x6a) + OP_PUSHDATA(len) + data
	if len(data) > 80 {
		return "", fmt.Errorf("OP_RETURN data too long: %d > 80", len(data))
	}

	script := make([]byte, 0, 2+len(data))
	script = append(script, 0x6a)        // OP_RETURN
	script = append(script, byte(len(data)))
	script = append(script, data...)

	// Serialized output: value(8LE=0) + script_len(varint) + script
	output := make([]byte, 0, 8+1+len(script))
	output = append(output, 0, 0, 0, 0, 0, 0, 0, 0) // value = 0
	output = append(output, byte(len(script)))
	output = append(output, script...)

	// Full tx: version(4LE) + input_count(1=0) + output_count(1=1) + output + locktime(4LE)
	tx := make([]byte, 0, 4+1+1+len(output)+4)
	tx = append(tx, 2, 0, 0, 0) // version 2
	tx = append(tx, 0)           // input count = 0
	tx = append(tx, 1)           // output count = 1
	tx = append(tx, output...)
	tx = append(tx, 0, 0, 0, 0) // locktime = 0

	return fmt.Sprintf("%x", tx), nil
}

// bitcoin_BlockHashFromHex is a local alias to avoid import cycle.
func bitcoin_BlockHashFromHex(hashHex string) ([]byte, error) {
	import_hack := []byte(hashHex) // placeholder to avoid unused import
	_ = import_hack
	// Decode big-endian display format to little-endian bytes
	b := make([]byte, 32)
	for i := 0; i < 32; i++ {
		hi := hexNibble(hashHex[i*2])
		lo := hexNibble(hashHex[i*2+1])
		b[31-i] = hi<<4 | lo
	}
	return b, nil
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}
