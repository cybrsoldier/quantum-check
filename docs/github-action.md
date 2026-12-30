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
      - uses: cybrsoldier/quantum-check@v0.21.0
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
| `dates` | | From version 0.13.0 on. `nist`, `ietf`, `eu`, `uk` or `all` compares the findings with [official dates](using.md#compare-with-official-dates). `us` too, from version 0.21.0 on |
| `dates-on` | today | From version 0.13.0 on. The day for these dates, such as `2031-01-01` |
| `fail-on-dates` | `false` | From version 0.13.0 on. `true` stops a change when a finding that counts has an official date that has passed on that day, or when the check could not run |
| `badge` | `false` | From version 0.13.0 on. `true` makes a [badge](#a-badge-that-stays-up-to-date). The output `badge` is the place of the picture |
| `since` | | From version 0.21.0 on. An earlier JSON report in the repository, such as `quantum-check-start.json`. The report and the badge then say [how many of its tasks are done](using.md#see-how-much-is-done) |
| `options` | `--timeout 5m` | More [settings](settings.md) for the check |

This warns only about what each pull request adds, and stops it when that is something at risk:

```yaml
      - uses: cybrsoldier/quantum-check@v0.21.0
        with:
          compare-with-base: true
          fail-on-risk: true
```

On a push there is no version to compare with, so there every finding counts. The same is true when the base version cannot be read, and then the run says so.

Submodules are compared too when the job has them. When a pull request moves a submodule to another version, check it out with its whole history, or what is in it counts as new.

## A badge that stays up to date

This workflow checks the main branch after each push and saves the badge on a branch of its own, named `quantum-check-badge`. It needs version 0.13.0 or newer. Put it in `.github/workflows/quantum-check-badge.yml`:

```yaml
name: Quantum Check badge
on:
  push:
    branches: [main]
permissions:
  contents: write
concurrency: quantum-check-badge
jobs:
  badge:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - id: check
        uses: cybrsoldier/quantum-check@v0.21.0
        with:
          badge: true
      - name: Save the badge
        if: steps.check.outputs.badge != ''
        env:
          BADGE: ${{ steps.check.outputs.badge }}
        run: |
          git switch --quiet --orphan quantum-check-badge
          cp "$BADGE" quantum-check.svg
          git add quantum-check.svg
          git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" commit --quiet --message "Quantum Check badge"
          git push --quiet --force origin quantum-check-badge
```

Then show it in your `README.md`. The path works as it is, also in a private repository:

```markdown
![Quantum Check](../../raw/quantum-check-badge/quantum-check.svg)
```

**Show how far you are.** With the report that you started with, the badge begins with words such as "4 of 7 tasks done". Make that report once, from the folder that the Action checks, and add it to your repository:

```sh
quantum-check code --format json . > quantum-check-start.json
```

Then add one line below `badge: true`. It needs version 0.21.0 or newer:

```yaml
          since: quantum-check-start.json
```

A report says which old methods your project uses. In a public repository everybody can read it. Without `--show-paths` it has short codes in place of the file names.

The workflow may write to your repository, so keep it apart from the one for pull requests, and let it run only for your own branch as above. The last command replaces the branch `quantum-check-badge` each time and touches no other branch.

## What it downloads

The action downloads the tool from our releases and checks that it is really ours. Your code stays on the GitHub runner, and only the findings go to code scanning when you turn it on.
