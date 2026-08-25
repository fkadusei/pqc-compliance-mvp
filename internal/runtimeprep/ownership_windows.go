//go:build windows

package runtimeprep

import "os"

// Windows service-SID ownership and ACL qualification remains a separate
// platform adapter. The portable command still enforces directory type,
// non-symlink paths, containment, and idempotent creation on Windows.
func ownedByCurrentUser(os.FileInfo) bool { return true }
