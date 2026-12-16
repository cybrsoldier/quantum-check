# Contributing

Thank you for helping. For a larger change, open an issue first so we can agree on it.

1. Run `gofmt -l .`, `go vet ./...` and `go test ./...` with the Go version in `go.mod`.
2. For a new rule, add a test that should match and one that should not.
3. Make up the keys, names and projects in your tests. Never add real keys, company code, scan results or internal host names.
4. Sign off each commit with `git commit -s`. It says you may share the work, under the [Developer Certificate of Origin](https://developercertificate.org/).

A new dependency needs a short reason and its license in [Third party notices](THIRD_PARTY_NOTICES.md).
