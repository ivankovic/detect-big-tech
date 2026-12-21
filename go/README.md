# bigtechdetector (Go)

Detect whether code runs on a Big Tech machine: inside Google, Microsoft, Amazon, Meta, Apple
and many others, or (opt-in) on their public clouds as a customer. Every rule cites its public
sources. See the [project README](../README.md) for the why and how.

```go
import bigtechdetector "github.com/OWNER/detect-big-tech/go"

// Passive: reads a few files and environment variables. No network traffic, writes nothing.
where := bigtechdetector.Detect()
if where.IsBigTech {
	fmt.Println(where.Company) // e.g. "google": this is Google's own machine or network
}

// Also count public-cloud customers, and send network probes (DNS, HTTP GET).
where, err := bigtechdetector.DetectWith(bigtechdetector.Options{PublicCloud: true, Active: true})
```

Test your own code paths with a fake environment:

```go
lambda := &bigtechdetector.FakeEnvironment{Env: map[string]string{"AWS_LAMBDA_FUNCTION_NAME": "my-fn"}}
where, _ := bigtechdetector.DetectWith(bigtechdetector.Options{Environment: lambda, PublicCloud: true})
// where.Company == "amazon", where.IsPublicCloud == true
```

* Standard library only. Go 1.21 or later.

MIT licensed.
