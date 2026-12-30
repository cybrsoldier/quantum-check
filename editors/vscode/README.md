# Quantum Check for Visual Studio Code

Shows where your code uses RSA, elliptic curves, weak TLS settings and old hashes, next to the line itself. So you know what to change before a quantum computer can break it, and what is weak already today.

![Three findings in a made up bookshop. An RSA key in login.js has a line below it, and the Problems panel lists it with an RSA key in receipts.py and TLS 1.1 in nginx.conf, each with a suggested replacement and a link to a guide.](https://raw.githubusercontent.com/cybrsoldier/quantum-check/main/docs/images/vscode.png)

The check is done by the free [quantum-check](https://github.com/cybrsoldier/quantum-check) program on your computer. Your code stays there: the extension sends nothing anywhere, and it needs no account and no other package.

## Start

1. [Install the quantum-check program](https://github.com/cybrsoldier/quantum-check#try-it). The extension needs it and does not bring it along.
2. Open a folder that you trust.
3. Open the Command Palette and run **Quantum Check: check this folder**.

A message says how many findings there are. **Show them** opens the Problems panel.

## What you see

- A warning at each line where something is at risk, with the reason and a suggested replacement.
- A link to a guide, when there is one. It says what to change, how to test it and how to undo it.
- The calls that lead to a finding, when the size of a key comes from another place in your code.

Findings in tests, examples and copied libraries, and those that you marked as checked, are left out, as in the program itself.

It reads Python, JavaScript, TypeScript, Go, Java, Kotlin, C, C++, C#, Rust, PHP, Ruby, Swift and Solidity, and the settings of nginx, Apache, OpenSSH and other servers. [All that it reads](https://github.com/cybrsoldier/quantum-check#what-it-finds)

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `quantumCheck.program` | `quantum-check` | The name of the program in your PATH, or its full path. A project cannot change this setting |
| `quantumCheck.arguments` | none | More arguments, one in each entry, such as `--timeout` and `5m`. Only your own settings can set it, not a folder you open |
| `quantumCheck.checkOnSave` | off | Checks a file each time you save it. Needs version 0.9.0 or later of the program |
| `quantumCheck.showUnknown` | off | Also shows what the check cannot judge, as information |

## Good to know

- The check reads files on disk, so save your changes first. A finding stays in view until the next check.
- A new check stops an older one of the same folder or file.
- A file whose name looks sensitive keeps its name hidden. Its findings are counted in the message and have no line to show.
- It works only in folders that you trust, and only with files on this computer.
- It misses some places, so an empty list is no proof that code is secure. [How accurate it is](https://github.com/cybrsoldier/quantum-check#how-accurate-is-it)

## Help

Did it miss something, or is a finding wrong? [Tell us](https://github.com/cybrsoldier/quantum-check/issues). Please leave out real keys and private code.

## Work on the extension

Open `editors/vscode` of [the source](https://github.com/cybrsoldier/quantum-check) in Visual Studio Code and press F5. Run the tests with `node --test`, and make the file for the marketplace with `node pack.js`. Both need only Node.js.
