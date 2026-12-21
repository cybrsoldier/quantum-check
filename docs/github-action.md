# Quantum Check in GitHub Actions

The action checks your code for RSA, elliptic curves, weak TLS settings and old hashes each time it changes. It is also on the [GitHub Marketplace](https://github.com/marketplace/actions/quantum-check).

Put this in `.github/workflows/quantum-check.yml`:

```yaml
name: Quantum Check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: cybrsoldier/quantum-check@v0.10.0
```

The report is on the page of the run. In a pull request, up to 10 findings are also shown as warnings beside the code, the most urgent first. All this only tells you and does not stop anyone. You can change that under `with:`.

| Setting | Default | What it does |
| --- | --- | --- |
| `path` | `.` | The folder to check |
| `code-scanning` | `false` | `true` shows the findings beside the code in GitHub code scanning. Add `security-events: write` to the permissions. Private repositories need GitHub Code Security |
| `annotations` | `true` | `false` turns the warnings beside the code off |
| `compare-with-base` | `false` | `true` also checks the version that a pull request starts from. Then only what the pull request adds is shown beside the code and counts. The report still lists the rest, as already in the baseline |
| `comment` | `false` | `true` writes what a pull request adds and removes in one comment, which later runs update. Add `pull-requests: write` to the permissions. A pull request from a fork never has that right, so there you find the report on the page of the run |
| `fail-on-risk` | `false` | `true` stops a change when something that counts is `at_risk`, or when the check could not run |
| `baseline` | | An earlier JSON report in the repository, such as `quantum-check-baseline.json`. Then only new findings stop a change |
| `options` | `--timeout 5m` | More [settings](settings.md) for the check |

This warns only about what each pull request adds, and stops it when that is something at risk:

```yaml
      - uses: cybrsoldier/quantum-check@v0.10.0
        with:
          compare-with-base: true
          fail-on-risk: true
```

On a push there is no version to compare with, so there every finding counts. The same is true when the base version cannot be read, and then the run says so.

Submodules are compared too when the job has them. When a pull request moves a submodule to another version, check it out with its whole history, or what is in it counts as new.

The action downloads the tool from our releases and checks that it is really ours. Your code stays on the GitHub runner, and only the findings go to code scanning when you turn it on.
