# Contributing

Thank you for helping. Reports, samples and documentation are as welcome as code. Please follow our [code of conduct](CODE_OF_CONDUCT.md).

## Report something

Use the [issue forms](https://github.com/cybrsoldier/quantum-check/issues/new/choose):

- **Wrong finding:** Quantum Check reports something that is not there, or gets the method, size or result wrong.
- **Missed finding:** your code uses a method that Quantum Check does not report.
- **Bug:** an error, a hang, a broken report, or something that does not match the documentation.
- **Idea:** a new check, language, report or way to use it.

Please never paste real keys, passwords, tokens or private code. A few made up lines that show the same thing are best. Report a security problem privately, as [SECURITY.md](SECURITY.md) explains.

## Find something to work on

- Issues with the [good first issue](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label are small and have a clear end. Most add a library rule or fill a gap in the documentation.
- [Add a sample](accuracy/README.md#add-a-sample) that Quantum Check gets wrong, or pick a missed place from [the results](accuracy/results.csv) and add the rule for it. The test then shows what got better.
- The [roadmap](ROADMAP.md) lists what we plan to build next.
- For a larger change, open an issue first so we can agree on it before you spend time on it.

Write a comment on an issue when you start, so that two people do not do the same work.

## Get credit for your work

You stay the author of your change when we merge it. We also thank you by your GitHub name in the [README](README.md#thank-you-to-our-contributors) and in the notes of the next version. This is for useful reports, samples and guides too, not only for code. If you would rather not be named, just tell us in the issue or pull request.

## Make a change

1. Run `gofmt -l .`, `go vet ./...` and `go test ./...` with the Go version in `go.mod`.
2. For a new rule, add a test that should match and one that should not.
3. Make up the keys, names and projects in your tests. Never add real keys, company code, scan results or internal host names.
4. Sign off each commit with `git commit -s`. It says you may share the work, under the [Developer Certificate of Origin](https://developercertificate.org/).

The folders `skills` and `.claude-plugin` hold text that other people give to their AI tools. A test has a fingerprint of the text, so each change to it also changes the test. Say in the pull request why it is needed.

A new dependency needs a short reason and its license in [Third party notices](THIRD_PARTY_NOTICES.md).

The built in rules for each language are in the `code` folder, in files such as `code/python_source.go` and `code/go_source.go`. [How Quantum Check is built](docs/how-it-is-built.md) gives the larger picture.
