// Copyright (C) 2024 The OpenTimestamps developers
//
// Go rewrite of the OpenTimestamps client.
// SPDX-License-Identifier: LGPL-3.0-or-later

// Package calendar implements the OpenTimestamps remote calendar HTTP client.
package calendar

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/opentimestamps/go-opentimestamps-client/core"
)

// CommitmentNotFoundError is returned when a calendar does not have the
// requested commitment.
type CommitmentNotFoundError struct {
	Reason string
}

func (e *CommitmentNotFoundError) Error() string {
	return fmt.Sprintf("commitment not found: %s", e.Reason)
}

// RemoteCalendar is an OpenTimestamps calendar server.
type RemoteCalendar struct {
	URL       string
	userAgent string
	client    *http.Client
}

// NewRemoteCalendar creates a calendar client with a custom User-Agent.
func NewRemoteCalendar(calendarURL, userAgent string) *RemoteCalendar {
	return &RemoteCalendar{
		URL:       calendarURL,
		userAgent: userAgent,
		client:    &http.Client{},
	}
}

// NewRemoteCalendarWithClient creates a calendar client with a custom HTTP client
// (useful for SOCKS5 proxy support).
func NewRemoteCalendarWithClient(calendarURL, userAgent string, client *http.Client) *RemoteCalendar {
	return &RemoteCalendar{
		URL:       calendarURL,
		userAgent: userAgent,
		client:    client,
	}
}

// Submit sends a digest to the calendar and returns the timestamp commitment.
func (c *RemoteCalendar) Submit(digest []byte, timeout time.Duration) (*core.Timestamp, error) {
	c.client.Timeout = timeout

	submitURL, err := url.JoinPath(c.URL, "digest")
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", submitURL, bytes.NewReader(digest))
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unknown response from calendar %s: %d", c.URL, resp.StatusCode)
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10001))
	if err != nil {
		return nil, err
	}
	if len(respBytes) > 10000 {
		return nil, fmt.Errorf("calendar response exceeded size limit")
	}

	ctx := core.NewBytesDeserializationContext(respBytes)
	return core.DeserializeTimestamp(ctx, digest, 256)
}

// GetTimestamp retrieves an upgraded timestamp for commitment from the calendar.
func (c *RemoteCalendar) GetTimestamp(commitment []byte, timeout time.Duration) (*core.Timestamp, error) {
	if timeout > 0 {
		c.client.Timeout = timeout
	}

	hexCommitment := fmt.Sprintf("%x", commitment)
	getURL, err := url.JoinPath(c.URL, "timestamp", hexCommitment)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("GET", getURL, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		msg := sanitiseResponseMsg(resp.Body)
		return nil, &CommitmentNotFoundError{Reason: msg}
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unknown response from calendar %s: %d", c.URL, resp.StatusCode)
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10001))
	if err != nil {
		return nil, err
	}
	if len(respBytes) > 10000 {
		return nil, fmt.Errorf("calendar response exceeded size limit")
	}

	ctx := core.NewBytesDeserializationContext(respBytes)
	return core.DeserializeTimestamp(ctx, commitment, 256)
}

func (c *RemoteCalendar) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.opentimestamps.v1")
	req.Header.Set("User-Agent", c.userAgent)
}

// sanitiseResponseMsg reads up to 160 bytes from r, replacing non-whitelisted
// characters with underscore, and returns the result as a string.
func sanitiseResponseMsg(r io.Reader) string {
	const whitelist = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789#-.,; "
	raw, _ := io.ReadAll(io.LimitReader(r, 160))
	result := make([]byte, len(raw))
	for i, b := range raw {
		if strings.ContainsRune(whitelist, rune(b)) {
			result[i] = b
		} else {
			result[i] = '_'
		}
	}
	return string(result)
}

// --- URL whitelist ---

// URLWhitelist is a glob-matching whitelist for calendar URLs.
type URLWhitelist struct {
	patterns []string
}

// DefaultCalendarWhitelist contains the default trusted calendar domains.
var DefaultCalendarWhitelist = &URLWhitelist{
	patterns: []string{
		"*.calendar.opentimestamps.org",
		"*.calendar.eternitywall.com",
		"*.calendar.catallaxy.com",
	},
}

// DefaultAggregators are the default calendar URLs used when no calendar is specified.
var DefaultAggregators = []string{
	"https://a.pool.opentimestamps.org",
	"https://b.pool.opentimestamps.org",
	"https://a.pool.eternitywall.com",
	"https://ots.btc.catallaxy.com",
}

// NewURLWhitelist creates an empty whitelist.
func NewURLWhitelist() *URLWhitelist {
	return &URLWhitelist{}
}

// Add adds a URL (with scheme) or a glob pattern to the whitelist.
func (w *URLWhitelist) Add(rawURL string) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		w.Add("http://" + rawURL)
		w.Add("https://" + rawURL)
		return
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	w.patterns = append(w.patterns, parsed.Scheme+"://"+parsed.Host+parsed.Path)
}

// Update copies all patterns from another whitelist.
func (w *URLWhitelist) Update(other *URLWhitelist) {
	w.patterns = append(w.patterns, other.patterns...)
}

// Contains reports whether rawURL matches any whitelisted pattern.
func (w *URLWhitelist) Contains(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	// Reject URLs with params, query, or fragment
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}

	for _, pattern := range w.patterns {
		pParsed, err := url.Parse(pattern)
		if err != nil {
			continue
		}
		if parsed.Scheme != pParsed.Scheme {
			continue
		}
		if parsed.Path != pParsed.Path {
			continue
		}
		if globMatch(pParsed.Host, parsed.Host) {
			return true
		}
	}
	return false
}

// globMatch matches host against pattern which may contain a leading '*.' wildcard.
func globMatch(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".rest.of.domain"
		return strings.HasSuffix(host, suffix) || host == pattern[2:]
	}
	return pattern == host
}
