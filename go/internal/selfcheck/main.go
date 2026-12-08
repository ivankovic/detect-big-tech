// Command selfcheck runs detection on this machine and prints the result in a fixed text form.
//
//	go run ./internal/selfcheck [--public-cloud] [--active] [--min-confidence LEVEL]
//
// Not part of the library (internal: it cannot be installed from outside this module). Every
// language has the same small program; tools/strace_check.py traces them, and CI compares
// their output on real machines. Exit status: 0 if Big Tech, else 1.
package main

import (
	"fmt"
	"os"

	btd "github.com/OWNER/detect-big-tech/go"
)

func main() {
	var opts btd.Options
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--public-cloud":
			opts.PublicCloud = true
		case "--active":
			opts.Active = true
		case "--min-confidence":
			if i++; i < len(args) {
				opts.MinConfidence = args[i]
			}
		default:
			fmt.Fprintln(os.Stderr, "unknown argument", args[i])
			os.Exit(2)
		}
	}
	r, err := btd.DetectWith(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	company := r.Company
	if company == "" {
		company = "none"
	}
	fmt.Printf("company: %s\npublic_cloud: %t\nmode: %s\n", company, r.IsPublicCloud, r.Mode)
	for _, m := range r.Matches {
		fmt.Printf("match: %s %s %s %s\n", m.RuleID, m.Kind, m.Confidence, m.Evidence)
	}
	if !r.IsBigTech {
		os.Exit(1)
	}
}
