// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

package cmds

import (
	"fmt"
	"os"
	"time"

	"github.com/opentimestamps/go-opentimestamps-client/calendar"
	"github.com/opentimestamps/go-opentimestamps-client/core"
)

// UpgradeTimestamp attempts to upgrade an incomplete timestamp to have Bitcoin
// blockchain attestations.  Returns nil on any progress or completion, a non-nil
// error only on hard failures.
//
// The returned bool indicates whether the timestamp changed.
func UpgradeTimestamp(timestamp *core.Timestamp, args *Args) error {
	_, err := upgradeTimestampInternal(timestamp, args)
	return err
}

// upgradeTimestampInternalReturnsChanged is like UpgradeTimestamp but also
// returns whether the timestamp changed.
func upgradeTimestampInternalReturnsChanged(timestamp *core.Timestamp, args *Args) (bool, error) {
	return upgradeTimestampInternal(timestamp, args)
}

func upgradeTimestampInternal(timestamp *core.Timestamp, args *Args) (bool, error) {
	changed := false

	getAttestations := func(ts *core.Timestamp) map[string]core.TimeAttestation {
		result := make(map[string]core.TimeAttestation)
		for _, pair := range ts.AllAttestations() {
			key := fmt.Sprintf("%T:%v", pair.Attestation, pair.Attestation)
			result[key] = pair.Attestation
		}
		return result
	}

	// First, check cache for every sub-timestamp.
	if args.Cache != nil {
		existingAtts := getAttestations(timestamp)
		walkStamp(timestamp, func(subStamp *core.Timestamp) {
			if cached, ok := args.Cache.Get(subStamp.Msg); ok {
				subStamp.Merge(cached) //nolint:errcheck
			}
		})
		newAtts := getAttestations(timestamp)
		newFromCache := 0
		for k := range newAtts {
			if _, found := existingAtts[k]; !found {
				newFromCache++
			}
		}
		if newFromCache > 0 {
			changed = true
			logInfo(args, "Got %d attestation(s) from cache", newFromCache)
		}
	}

	for !isTimestampComplete(timestamp) {
		foundNew := false

		// Walk the timestamp looking for PendingAttestations on directly-attested nodes.
		directlyVerified(timestamp, func(subStamp *core.Timestamp) {
			for _, att := range subStamp.Attestations {
				pending, ok := att.(*core.PendingAttestation)
				if !ok {
					continue
				}

				calendarURLs := args.CalendarURLs
				if len(calendarURLs) == 0 {
					// No override; check whitelist
					if !args.Whitelist.Contains(pending.URI) {
						logWarning("Ignoring attestation from calendar %s: Calendar not in whitelist", pending.URI)
						continue
					}
					calendarURLs = []string{pending.URI}
				}

				commitment := subStamp.Msg
				for _, calURL := range calendarURLs {
					logDebug(args, "Checking calendar %s for %x", pending.URI, commitment)
					cal := remoteCalendar(args, calURL)

					upgraded, err := cal.GetTimestamp(commitment, 0)
					if err != nil {
						switch err.(type) {
						case *calendar.CommitmentNotFoundError:
							logWarning("Calendar %s: %s", pending.URI, err)
						default:
							logWarning("Calendar %s: %s", pending.URI, err)
						}
						continue
					}

					attsFromRemote := getAttestations(upgraded)
					if len(attsFromRemote) > 0 {
						logInfo(args, "Got %d attestation(s) from %s", len(attsFromRemote), calURL)
					}

					existingAtts := getAttestations(timestamp)
					newAtts := 0
					for k := range attsFromRemote {
						if _, found := existingAtts[k]; !found {
							newAtts++
						}
					}

					if newAtts > 0 {
						changed = true
						foundNew = true
						if args.Cache != nil {
							args.Cache.Merge(upgraded)
						}
						subStamp.Merge(upgraded) //nolint:errcheck
					}
				}
			}
		})

		if !args.Wait {
			break
		}
		if foundNew {
			continue
		}
		logInfo(args, "Timestamp not complete; waiting %d sec before trying again", args.WaitInterval)
		time.Sleep(time.Duration(args.WaitInterval) * time.Second)
	}

	return changed, nil
}

// isTimestampComplete reports whether any BitcoinBlockHeaderAttestation exists.
func isTimestampComplete(ts *core.Timestamp) bool {
	for _, pair := range ts.AllAttestations() {
		if _, ok := pair.Attestation.(*core.BitcoinBlockHeaderAttestation); ok {
			return true
		}
	}
	return false
}

// walkStamp calls fn for every node in the timestamp tree (depth-first).
func walkStamp(ts *core.Timestamp, fn func(*core.Timestamp)) {
	fn(ts)
	for _, e := range ts.Ops.Entries() {
		walkStamp(e.Stamp, fn)
	}
}

// directlyVerified calls fn for nodes that have at least one attestation.
func directlyVerified(ts *core.Timestamp, fn func(*core.Timestamp)) {
	if len(ts.Attestations) > 0 {
		fn(ts)
	}
	for _, e := range ts.Ops.Entries() {
		directlyVerified(e.Stamp, fn)
	}
}

// UpgradeCommand upgrades .ots files in-place.
func UpgradeCommand(args *Args, filePaths []string, dryRun bool) error {
	for _, path := range filePaths {
		if err := upgradeFile(args, path, dryRun); err != nil {
			return err
		}
	}
	return nil
}

func upgradeFile(args *Args, path string, dryRun bool) error {
	logDebug(args, "Upgrading %s", path)

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("could not open %q: %w", path, err)
	}

	ctx := core.NewStreamDeserializationContext(f)
	dt, err := core.DeserializeDetachedTimestampFile(ctx)
	f.Close()
	if err != nil {
		return fmt.Errorf("invalid timestamp file %q: %w", path, err)
	}

	changed, err := upgradeTimestampInternal(dt.Timestamp, args)
	if err != nil {
		return err
	}

	if changed && !dryRun {
		backupPath := path + ".bak"
		if _, err := os.Stat(backupPath); err == nil {
			return fmt.Errorf("could not backup timestamp: %q already exists", backupPath)
		}
		if err := os.Rename(path, backupPath); err != nil {
			return fmt.Errorf("could not backup timestamp: %w", err)
		}

		out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return fmt.Errorf("could not write upgraded timestamp: %w", err)
		}
		defer out.Close()

		wctx := core.NewStreamSerializationContext(out)
		if err := dt.Serialize(wctx); err != nil {
			return fmt.Errorf("could not serialize upgraded timestamp: %w", err)
		}
	}

	if isTimestampComplete(dt.Timestamp) {
		logInfo(args, "Success! Timestamp complete")
	} else {
		return fmt.Errorf("failed! Timestamp not complete")
	}
	return nil
}
