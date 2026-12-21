//go:build unix

package bigtechdetector

import (
	"os"
	"syscall"
)

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return syscall.Access(path, 0x1 /* X_OK */) == nil
}

func executableSuffixes() []string { return []string{""} }
