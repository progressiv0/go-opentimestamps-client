// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package cache implements a persistent on-disk cache for OpenTimestamps
// attestations.  The cache directory layout is identical to the Python client:
//
//	<path>/HH/HH/HH/HH/<full_hex_commitment>
//
// where HH is the two-hex-digit encoding of the first four bytes of the
// commitment.
package cache

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

const cacheVersion = "1.0\n"

// TimestampCache is a persistent, file-backed cache of timestamp proofs.
// A nil path disables caching entirely.
type TimestampCache struct {
	path string
}

// NewTimestampCache creates (or opens) a cache at path.
// If path is empty the cache is disabled.
func NewTimestampCache(path string) (*TimestampCache, error) {
	c := &TimestampCache{path: path}
	if path == "" {
		return c, nil
	}

	versionFile := filepath.Join(path, "version")
	data, err := os.ReadFile(versionFile)
	if os.IsNotExist(err) {
		// Create a fresh cache
		if err := os.MkdirAll(path, 0o755); err != nil {
			return nil, fmt.Errorf("could not create cache directory %q: %w", path, err)
		}
		if err := os.WriteFile(versionFile, []byte(cacheVersion), 0o644); err != nil {
			return nil, fmt.Errorf("could not write cache version: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("could not read cache version: %w", err)
	} else {
		parts := strings.SplitN(strings.TrimSpace(string(data)), ".", 2)
		if len(parts) < 2 || parts[0] != "1" {
			return nil, fmt.Errorf("unknown timestamp cache version: %q", string(data))
		}
	}
	return c, nil
}

// Get retrieves a cached Timestamp for commitment, or returns (nil, false).
func (c *TimestampCache) Get(commitment []byte) (*core.Timestamp, bool) {
	if c.path == "" {
		return nil, false
	}
	if len(commitment) > 64 { // avoid filename-too-long errors
		return nil, false
	}

	path := c.commitmentToPath(commitment)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}

	ctx := core.NewBytesDeserializationContext(data)
	ts, err := core.DeserializeTimestamp(ctx, commitment, 256)
	if err != nil {
		return nil, false
	}
	return ts, true
}

// Merge incorporates the attestations from newTimestamp into the cached
// timestamp for the same commitment, then saves the result.
func (c *TimestampCache) Merge(newTimestamp *core.Timestamp) {
	if c.path == "" {
		return
	}

	existing, ok := c.Get(newTimestamp.Msg)
	if !ok {
		existing, _ = core.NewTimestamp(newTimestamp.Msg)
	}
	if existing == nil {
		return
	}
	if err := existing.Merge(newTimestamp); err != nil {
		return
	}
	c.save(existing)
}

func (c *TimestampCache) save(ts *core.Timestamp) {
	path := c.commitmentToPath(ts.Msg)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	// Write to a temp file first for crash safety
	tmp := path + ".tmp"
	ctx := core.NewBytesSerializationContext()
	if err := ts.Serialize(ctx); err != nil {
		return
	}
	if err := os.WriteFile(tmp, ctx.GetBytes(), 0o644); err != nil {
		return
	}
	os.Rename(tmp, path) //nolint:errcheck
}

func (c *TimestampCache) commitmentToPath(commitment []byte) string {
	h := hex.EncodeToString(commitment)
	// Use the first 4 bytes as a 4-level directory hierarchy.
	return filepath.Join(
		c.path,
		h[0:2],
		h[2:4],
		h[4:6],
		h[6:8],
		h,
	)
}

// DefaultCacheDir returns the platform-appropriate default cache directory
// (mirrors Python's appdirs.user_cache_dir('ots', 'opentimestamps')).
func DefaultCacheDir() string {
	home, _ := os.UserHomeDir()
	switch {
	case isLinux():
		cacheHome := os.Getenv("XDG_CACHE_HOME")
		if cacheHome == "" {
			cacheHome = filepath.Join(home, ".cache")
		}
		return filepath.Join(cacheHome, "ots")
	case isDarwin():
		return filepath.Join(home, "Library", "Caches", "ots")
	default: // Windows
		appData := os.Getenv("LOCALAPPDATA")
		if appData == "" {
			appData = os.Getenv("APPDATA")
		}
		return filepath.Join(appData, "opentimestamps", "ots", "Cache")
	}
}
