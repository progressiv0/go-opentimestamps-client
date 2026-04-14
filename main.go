// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// Original Python implementation: https://github.com/opentimestamps/opentimestamps-client
//
// SPDX-License-Identifier: LGPL-3.0-or-later

// ots is the OpenTimestamps command-line client rewritten in Go.
package main

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/net/proxy"

	"github.com/opentimestamps/go-opentimestamps-client/bitcoin"
	"github.com/opentimestamps/go-opentimestamps-client/cache"
	"github.com/opentimestamps/go-opentimestamps-client/calendar"
	"github.com/opentimestamps/go-opentimestamps-client/cmds"
)

const version = "0.7.2"

func main() {
	args := cmds.NewArgs()

	var (
		quiet            int
		verbose          int
		whitelistURLs    []string
		noDefaultWL      bool
		cachePath        string
		noCache          bool
		btcTestnet       bool
		btcRegtest       bool
		noBitcoin        bool
		waitFlag         bool
		waitInterval     int
		socks5Proxy      string
		bitcoinNode      string
	)

	root := &cobra.Command{
		Use:     "ots",
		Short:   "OpenTimestamps client",
		Version: version,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			args.Verbosity = verbose - quiet
			setupLogging(args.Verbosity)

			// Cache
			if noCache {
				cachePath = ""
			} else if cachePath == "" {
				cachePath = cache.DefaultCacheDir()
			}
			c, err := cache.NewTimestampCache(cachePath)
			if err != nil {
				return fmt.Errorf("could not open cache: %w", err)
			}
			args.Cache = c

			// Whitelist
			wl := calendar.NewURLWhitelist()
			if !noDefaultWL {
				wl.Update(calendar.DefaultCalendarWhitelist)
			}
			for _, u := range whitelistURLs {
				wl.Add(u)
			}
			args.Whitelist = wl

			// Bitcoin network
			switch {
			case noBitcoin:
				args.UseBitcoin = false
			case btcTestnet:
				args.BtcNet = bitcoin.Testnet
			case btcRegtest:
				args.BtcNet = bitcoin.Regtest
			default:
				args.BtcNet = bitcoin.Mainnet
			}

			args.Wait = waitFlag
			args.WaitInterval = waitInterval

			// SOCKS5 proxy
			httpClient := &http.Client{}
			if socks5Proxy != "" {
				proxyURL, err := url.Parse("socks5://" + socks5Proxy)
				if err != nil {
					return fmt.Errorf("invalid SOCKS5 proxy: %w", err)
				}
				dialer, err := proxy.FromURL(proxyURL, proxy.Direct)
				if err != nil {
					return fmt.Errorf("could not create SOCKS5 dialer: %w", err)
				}
				transport := &http.Transport{}
				transport.Dial = dialer.Dial //nolint:staticcheck
				httpClient = &http.Client{Transport: transport}
			}
			args.HTTPClient = httpClient

			// Bitcoin setup factory
			args.SetupBitcoin = func() (*bitcoin.RPCClient, error) {
				return bitcoin.NewRPCClient(bitcoinNode, args.BtcNet, httpClient)
			}

			return nil
		},
	}

	// Persistent flags
	pf := root.PersistentFlags()
	pf.CountVarP(&quiet, "quiet", "q", "Be more quiet.")
	pf.CountVarP(&verbose, "verbose", "v", "Be more verbose.")
	pf.StringArrayVarP(&whitelistURLs, "whitelist", "l", nil, "Add a calendar to the whitelist.")
	pf.BoolVar(&noDefaultWL, "no-default-whitelist", false, "Do not load the default remote calendar whitelist.")
	pf.StringVar(&cachePath, "cache", "", "Location of the timestamp cache (default: platform cache dir)")
	pf.BoolVar(&noCache, "no-cache", false, "Disable the timestamp cache.")
	pf.BoolVar(&btcTestnet, "btc-testnet", false, "Use Bitcoin testnet.")
	pf.BoolVar(&btcRegtest, "btc-regtest", false, "Use Bitcoin regtest.")
	pf.BoolVar(&noBitcoin, "no-bitcoin", false, "Disable Bitcoin entirely.")
	pf.BoolVarP(&waitFlag, "wait", "w", false, "Wait until timestamp is confirmed in Bitcoin blockchain.")
	pf.IntVar(&waitInterval, "wait-interval", 30, "Seconds between wait poll attempts.")
	pf.StringVar(&socks5Proxy, "socks5-proxy", "", "Route all traffic through a SOCKS5 proxy (format: host[:port]).")
	pf.StringVar(&bitcoinNode, "bitcoin-node", "", "Bitcoin node URL (defaults to local configuration).")

	// --- stamp ---
	var (
		stampCalendars []string
		stampBtcWallet bool
		stampTimeout   int
		stampM         int
	)
	stampCmd := &cobra.Command{
		Use:     "stamp [FILE...]",
		Aliases: []string{"s"},
		Short:   "Timestamp files",
		RunE: func(cmd *cobra.Command, files []string) error {
			args.CalendarURLs = stampCalendars
			args.UsebtcWallet = stampBtcWallet
			args.Timeout = stampTimeout
			args.M = stampM
			return cmds.StampFiles(args, files)
		},
	}
	sf := stampCmd.Flags()
	sf.StringArrayVarP(&stampCalendars, "calendar", "c", nil, "Calendar URL (may be specified multiple times).")
	sf.BoolVarP(&stampBtcWallet, "btc-wallet", "b", false, "Create timestamp with the local Bitcoin wallet.")
	sf.IntVar(&stampTimeout, "timeout", 5, "Timeout before giving up on a calendar (seconds).")
	sf.IntVarP(&stampM, "m", "m", 2, "Minimum calendars that must reply.")
	root.AddCommand(stampCmd)

	// --- upgrade ---
	var (
		upgradeCalendars []string
		upgradeDryRun    bool
	)
	upgradeCmd := &cobra.Command{
		Use:     "upgrade FILE...",
		Aliases: []string{"u"},
		Short:   "Upgrade remote calendar timestamps to be locally verifiable",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, files []string) error {
			args.CalendarURLs = upgradeCalendars
			return cmds.UpgradeCommand(args, files, upgradeDryRun)
		},
	}
	uf := upgradeCmd.Flags()
	uf.StringArrayVarP(&upgradeCalendars, "calendar", "c", nil, "Override calendars in timestamp.")
	uf.BoolVarP(&upgradeDryRun, "dry-run", "n", false, "Perform a trial upgrade without modifying the existing timestamp.")
	root.AddCommand(upgradeCmd)

	// --- verify ---
	var (
		verifyTarget    string
		verifyHexDigest string
	)
	verifyCmd := &cobra.Command{
		Use:     "verify TIMESTAMP",
		Aliases: []string{"v"},
		Short:   "Verify a timestamp",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, files []string) error {
			return cmds.VerifyCommand(args, files[0], verifyTarget, verifyHexDigest)
		},
	}
	vf := verifyCmd.Flags()
	vf.StringVarP(&verifyTarget, "file", "f", "", "Specify target file explicitly.")
	vf.StringVarP(&verifyHexDigest, "digest", "d", "", "Verify a hex-encoded digest rather than a file.")
	root.AddCommand(verifyCmd)

	// --- info ---
	infoCmd := &cobra.Command{
		Use:     "info FILE",
		Aliases: []string{"i"},
		Short:   "Show information on a timestamp",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, files []string) error {
			return cmds.InfoCommand(args, files[0])
		},
	}
	root.AddCommand(infoCmd)

	// --- prune ---
	var (
		pruneVerify   []string
		pruneDiscard  []string
		pruneNoVerify bool
	)
	pruneCmd := &cobra.Command{
		Use:     "prune TIMESTAMP",
		Aliases: []string{"p"},
		Short:   "Prune timestamp",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, files []string) error {
			return cmds.PruneCommand(args, files[0], pruneVerify, pruneDiscard, pruneNoVerify)
		},
	}
	prf := pruneCmd.Flags()
	prf.StringArrayVar(&pruneVerify, "verify", nil, "Verify attestations from specified notary (e.g. btc).")
	prf.StringArrayVar(&pruneDiscard, "discard", nil, "Discard attestations from specified notary (e.g. pending:*).")
	prf.BoolVar(&pruneNoVerify, "no-verify", false, "Do not verify any attestation.")
	root.AddCommand(pruneCmd)

	if err := root.Execute(); err != nil {
		log.Fatal(err)
		os.Exit(1)
	}
}

func setupLogging(verbosity int) {
	log.SetFlags(0)
	if verbosity >= 0 {
		log.SetPrefix("")
	} else {
		// Suppress info messages when quiet
		log.SetOutput(os.Stderr)
	}
}
