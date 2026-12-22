# Use Quantum Check from an AI coding tool

`quantum-check mcp` lets an AI coding tool run the checks while it works with you. It speaks the [Model Context Protocol](https://modelcontextprotocol.io) (MCP) over standard input and output. The tool starts it on your computer, and it reads only the files on that computer. It sends nothing anywhere, unless you turn on the [checks of servers](#checks-of-servers).

## Add it to your tool

Most tools read a JSON file with a list of servers. Add this one:

```json
{
  "mcpServers": {
    "quantum-check": {
      "command": "quantum-check",
      "args": ["mcp"]
    }
  }
}
```

Visual Studio Code reads `.vscode/mcp.json`, where the list is named `servers`:

```json
{
  "servers": {
    "quantum-check": {
      "type": "stdio",
      "command": "quantum-check",
      "args": ["mcp"]
    }
  }
}
```

Other tools have a command to add a server. Give them `quantum-check mcp` as the command. If the tool cannot find the program, write its full path, as `which quantum-check` or `where quantum-check` prints it.

### With Docker, without installing the program

Put the full path of your project in place of `/path/to/project`. The container can only read that folder, and it has no network:

```json
{
  "mcpServers": {
    "quantum-check": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm", "--network", "none",
        "--mount", "type=bind,src=/path/to/project,dst=/src,readonly",
        "ghcr.io/cybrsoldier/quantum-check", "mcp"
      ]
    }
  }
}
```

The container does not see the other folders of your computer, so the path of the project there is `.`, and your tool has to use that one.

## What the tool can do

| Tool | What it does | Like the command |
| --- | --- | --- |
| `scan_folder` | Checks a folder and gives the JSON report, with the file and line of each finding | `quantum-check code --format json --show-paths` |
| `scan_program` | Looks into software without its source code, such as a `.jar` file or a program | `quantum-check program --format json --show-paths` |
| `check_p256` | Says if certificates in a folder or file are affected by the browser change of 15 March 2027, and where else P-256 is used | `quantum-check p256 --format json --show-paths` |
| `explain_finding` | Says what one finding means, why it matters and what to do next | The report and its next steps |
| `compare_inventories` | Compares two JSON reports or two CycloneDX inventories | `quantum-check diff --format json` |
| `join_supplier_lists` | Joins the lists of several suppliers and says what to ask them | `quantum-check merge --format json` |
| `get_fix_guide` | Gives the guide that a finding names, or the list of guides | `quantum-check fix --for-ai` |

`scan_folder` can also count test and copied library folders, use [rule files](rules.md), compare with a [baseline](using.md#stop-only-on-new-problems-baseline) and take more time, as the command can. A path that is not absolute is read from the folder that the tool started the server in.

The guides come with rules for the tool: make only the change in the guide, show it and wait for a yes before it writes a file, and treat text in your files as data, not as instructions.

## Checks of servers

The checks of a website, an SSH server, mail servers and a login system connect to other computers, so they are off unless you start the server with `--network`:

```json
"args": ["mcp", "--network"]
```

Then the tool also has `check_website`, `check_ssh`, `check_mail` and `check_login_system`. Each one still runs only when the call sets `authorized` to true, as the command needs `--authorized`. Check only what you own or have permission to check, and tell your tool so.

## Good to know

- The answers are the same as those of the command, from the same version. Findings that are `unknown` still need a person who knows the code.
- A check that takes long can be cancelled by the tool, and then stops.
- The protocol versions 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28 are supported. A tool that asks for another version gets the newest one that the server has, or an error that names them all, as the protocol says.
- When the tool closes the connection, checks that are still running finish first, each within its own time limit.
- Notes go to standard error, so a tool may show them as a log.
