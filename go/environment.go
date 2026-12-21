package bigtechdetector

import (
	"io"
	"os"
	"strings"
)

const maxRead = 64 * 1024

// Environment is where detection reads its signals from. SystemEnvironment is the real
// machine; FakeEnvironment lets you test code that calls DetectWith.
type Environment interface {
	// Getenv returns an environment variable and whether it is set.
	Getenv(name string) (string, bool)
	// ReadFile returns up to 64 KiB of an absolute path's contents. It never writes.
	ReadFile(path string) (string, bool)
	// Hostname returns gethostname(), never a DNS lookup.
	Hostname() (string, bool)
	// Exists reports whether a path exists (any type), from its metadata only.
	Exists(path string) bool
	// IsExecutable reports whether a path is an executable regular file.
	IsExecutable(path string) bool
	// PathListSeparator separates the entries of PATH.
	PathListSeparator() string
	// ExecutableSuffixes are tried when looking for executables on PATH (Windows: PATHEXT).
	ExecutableSuffixes() []string
}

// SystemEnvironment is the real machine: environment variables, read-only file access and
// gethostname(). It sends no network traffic and writes nothing.
type SystemEnvironment struct{}

func (SystemEnvironment) Getenv(name string) (string, bool) { return os.LookupEnv(name) }

func (SystemEnvironment) ReadFile(path string) (string, bool) {
	f, err := os.Open(path) // O_RDONLY|O_CLOEXEC
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return "", false
	}
	return strings.ToValidUTF8(string(b), "�"), true
}

func (SystemEnvironment) Hostname() (string, bool) {
	h, err := os.Hostname() // uname(2)/GetComputerNameExW; never a DNS query
	return h, err == nil
}

func (SystemEnvironment) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (SystemEnvironment) IsExecutable(path string) bool { return isExecutable(path) }

func (SystemEnvironment) PathListSeparator() string { return string(os.PathListSeparator) }

func (SystemEnvironment) ExecutableSuffixes() []string { return executableSuffixes() }

// FakeEnvironment is a fully controlled Environment, for tests of code that calls DetectWith:
//
//	lambda := &bigtechdetector.FakeEnvironment{Env: map[string]string{"AWS_LAMBDA_FUNCTION_NAME": "my-fn"}}
//	where, _ := bigtechdetector.DetectWith(bigtechdetector.Options{Environment: lambda, PublicCloud: true})
//
// A path in Files exists, and counts as an executable file; PATH is split on ":".
type FakeEnvironment struct {
	Env   map[string]string
	Files map[string]string // absolute path -> contents
	Host  string            // "" means gethostname() fails
	// Reads records every path ReadFile was asked for.
	Reads []string
}

func (f *FakeEnvironment) Getenv(name string) (string, bool) {
	v, ok := f.Env[name]
	return v, ok
}

func (f *FakeEnvironment) ReadFile(path string) (string, bool) {
	f.Reads = append(f.Reads, path)
	v, ok := f.Files[path]
	if len(v) > maxRead {
		v = v[:maxRead]
	}
	return v, ok
}

func (f *FakeEnvironment) Hostname() (string, bool) { return f.Host, f.Host != "" }

func (f *FakeEnvironment) Exists(path string) bool {
	_, ok := f.Files[path]
	return ok
}

func (f *FakeEnvironment) IsExecutable(path string) bool { return f.Exists(path) }

func (f *FakeEnvironment) PathListSeparator() string { return ":" }

func (f *FakeEnvironment) ExecutableSuffixes() []string { return []string{""} }
