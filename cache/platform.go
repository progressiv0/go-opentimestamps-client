// Copyright (C) 2024 The OpenTimestamps developers
// SPDX-License-Identifier: LGPL-3.0-or-later

package cache

import "runtime"

func isLinux() bool  { return runtime.GOOS == "linux" }
func isDarwin() bool { return runtime.GOOS == "darwin" }
