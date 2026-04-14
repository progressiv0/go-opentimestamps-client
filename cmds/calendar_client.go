// Copyright (C) 2024 The OpenTimestamps developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package cmds

import (
	"log"

	"github.com/opentimestamps/go-opentimestamps-client/calendar"
)

const version = "0.7.2"

// remoteCalendar creates a RemoteCalendar with the correct User-Agent.
func remoteCalendar(args *Args, calendarURL string) *calendar.RemoteCalendar {
	ua := "OpenTimestamps-Client/" + version
	return calendar.NewRemoteCalendarWithClient(calendarURL, ua, args.HTTPClient)
}

// defaultCalendarURLs returns the four default calendar aggregators.
func defaultCalendarURLs() []string {
	return []string{
		"https://a.pool.opentimestamps.org",
		"https://b.pool.opentimestamps.org",
		"https://a.pool.eternitywall.com",
		"https://ots.btc.catallaxy.com",
	}
}

// calendarURLsOrDefault returns args.CalendarURLs if non-empty, else the defaults.
func calendarURLsOrDefault(args *Args) []string {
	if len(args.CalendarURLs) > 0 {
		return args.CalendarURLs
	}
	return defaultCalendarURLs()
}

// logDebug logs at debug level (verbosity > 0).
func logDebug(args *Args, format string, v ...interface{}) {
	if args.Verbosity > 0 {
		log.Printf("[DEBUG] "+format, v...)
	}
}

// logInfo logs at info level (verbosity >= 0).
func logInfo(args *Args, format string, v ...interface{}) {
	if args.Verbosity >= 0 {
		log.Printf(format, v...)
	}
}

// logWarning always logs warnings.
func logWarning(format string, v ...interface{}) {
	log.Printf("[WARNING] "+format, v...)
}
