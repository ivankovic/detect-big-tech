//go:build !unix && !windows

package bigtechdetector

import "os"

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func executableSuffixes() []string { return []string{""} }
