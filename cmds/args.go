// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package cmds implements the ots subcommands: stamp, verify, upgrade, info, prune.
package cmds

import (
	"net/http"

	"github.com/opentimestamps/go-opentimestamps-client/bitcoin"
	"github.com/opentimestamps/go-opentimestamps-client/cache"
	"github.com/opentimestamps/go-opentimestamps-client/calendar"
)

// Args holds the parsed command-line options shared by all subcommands.
type Args struct {
	// Logging verbosity: positive = verbose, negative = quiet
	Verbosity int

	// Cache (may be disabled)
	Cache *cache.TimestampCache

	// Calendar URLs to use (may be overridden per command)
	CalendarURLs []string

	// Calendar URL whitelist
	Whitelist *calendar.URLWhitelist

	// Bitcoin settings
	UseBitcoin    bool
	BtcNet        bitcoin.NetworkParams
	UsebtcWallet  bool
	BitcoinNodeURL string

	// Wait for blockchain confirmation
	Wait         bool
	WaitInterval int // seconds

	// Calendar timeout in seconds
	Timeout int

	// M-of-N calendar minimum
	M int

	// HTTP client (may be configured with SOCKS5 proxy)
	HTTPClient *http.Client

	// SetupBitcoin is a lazy factory for the Bitcoin RPC client.
	SetupBitcoin func() (*bitcoin.RPCClient, error)

	// DryRun disables writing files (upgrade --dry-run)
	DryRun bool
}

// NewArgs creates an Args with sensible defaults.
func NewArgs() *Args {
	return &Args{
		Verbosity:    0,
		CalendarURLs: nil,
		Whitelist:    calendar.NewURLWhitelist(),
		UseBitcoin:   true,
		BtcNet:       bitcoin.Mainnet,
		Wait:         false,
		WaitInterval: 30,
		Timeout:      5,
		M:            2,
		HTTPClient:   &http.Client{},
	}
}
