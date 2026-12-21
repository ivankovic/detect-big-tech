//go:build windows

package bigtechdetector

import (
	"os"
	"strings"
)

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func executableSuffixes() []string {
	exts, ok := os.LookupEnv("PATHEXT")
	if !ok {
		exts = ".COM;.EXE;.BAT;.CMD"
	}
	out := []string{""}
	for _, e := range strings.Split(exts, ";") {
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}
