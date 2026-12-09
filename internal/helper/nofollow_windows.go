//go:build windows

package helper

import "io/fs"

// noFollow and nonBlock: the helper runs only on Linux (tests on Windows).
const (
	noFollow = 0
	nonBlock = 0
)

// ownerUID: Windows has no numeric owners; the checks are skipped there.
func ownerUID(fs.FileInfo) (uint32, bool) { return 0, false }
