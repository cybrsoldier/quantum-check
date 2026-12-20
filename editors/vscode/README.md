# Quantum Check for Visual Studio Code

Shows where your code uses RSA, elliptic curves, weak TLS settings and old hashes, next to the line itself. The check is done by the [quantum-check](https://github.com/cybrsoldier/quantum-check) program on your computer. The extension sends nothing anywhere and has no dependencies.

## Start

The extension is not in the marketplace yet. [Try it from the source](#try-it-from-the-source) until then.

1. [Install quantum-check](https://github.com/cybrsoldier/quantum-check#readme).
2. Open a folder that you trust.
3. Run **Quantum Check: check this folder** from the Command Palette.

Findings at risk are shown as warnings in the editor and in the Problems panel. Each one can have a link to a guide. Findings in tests, examples and copied libraries, and those marked as accepted, are left out, as in the program itself.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `quantumCheck.program` | `quantum-check` | The name of the program in your PATH, or its full path. A project cannot change this setting. |
| `quantumCheck.arguments` | none | More arguments, one in each entry, such as `--timeout` and `5m`. Only your own settings can set it, not a folder you open |
| `quantumCheck.checkOnSave` | off | Checks a file each time you save it. Needs version 0.9.0 or later of the program. |
| `quantumCheck.showUnknown` | off | Also shows what the check cannot judge, as information |

## Good to know

- The check reads files on disk, so save your changes first. A finding stays in view until the next check.
- A new check stops an older one of the same folder or file.
- A file whose name looks sensitive keeps its name hidden. Its findings are counted in the message and have no line to show.
- It works only in folders that you trust, and only with files on this computer.
- No finding is no proof that code is secure. [What the check can and cannot see](https://github.com/cybrsoldier/quantum-check/blob/main/docs/using.md)

## Try it from the source

Open `editors/vscode` in Visual Studio Code and press F5. Run its tests with `node --test`. They need nothing else.
