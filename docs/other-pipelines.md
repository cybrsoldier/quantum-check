# Quantum Check in GitLab and Azure Pipelines

Copy one of these into your project:

- [GitLab CI/CD](pipelines/gitlab-ci.yml)
- [Azure Pipelines](pipelines/azure-pipelines.yml), for Azure DevOps Services

> **Not yet tried on the real services.** The formats follow the documentation of GitLab and Azure. The shell commands in both files were run in a Linux container, with a good download and with a changed one. If something does not work for you, please [open an issue](https://github.com/cybrsoldier/quantum-check/issues).

## What a run does

1. It downloads one version of Quantum Check from its release page, and the file with the checksums.
2. It compares the checksum, and stops before the program starts when it is not the right one.
3. It checks your code and prints the report.
4. It keeps two files with the run: a report to share in HTML, and a SARIF file for other tools. Both show file names.

The code stays on the machine that runs the job.

## Decide what stops a run

| Options in the file | The run stops for |
| --- | --- |
| `--allow-unknown` (as delivered) | Only a check that did not run |
| `--allow-unknown --fail-on-risk` | A finding at risk that counts |
| `--fail-on-risk` | A finding at risk, and everything that is unknown or could not be checked |

To stop only on new problems, add [a baseline](using.md#stop-only-on-new-problems-baseline).

## Good to know

- Change the version in one place at the top of the file. Use 0.9.0 or later.
- The Docker image holds only the program and no shell, so it cannot be the image of a GitLab job.
- `QUANTUM_CHECK_DOWNLOADS` sets another address for the downloads, such as a mirror in your own network. The checksums come from the same place, so use one that you trust.
- GitLab shows SARIF files on its Security tab only in the Ultimate tier. The lines for it are in the file as a comment.
- On Azure DevOps Server, use the task Publish Build Artifacts in place of `publish`.
