# How it works

## Checking code

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/how-it-works-dark.svg">
  <img src="images/how-it-works-light.svg" width="100%" alt="Five steps inside a box labelled, your computer, your code stays here. 1 Open your folder, with no internet needed. 2 Choose the files it knows, secrets are skipped. 3 Read each file, never run it. 4 Sort into ready, at risk or unknown. 5 Report as plain text, JSON or an inventory.">
</picture>

1. **Open.** You name a folder. The tool looks only inside it and does not follow links out of it.
2. **Choose.** It picks the files it understands. It skips `node_modules`, `.git` and names that suggest a secret, such as `.env` or `secrets.json`. Source code with such a word in its name, such as `SecretKey.java` or `add_secret.rb`, is read. In a folder such as `secrets` or `credentials` it opens only source code, and the report says when other files are there.
3. **Read.** It reads each file as text. It never runs your code or installs anything. For a private key, it only notes that the file is there.
4. **Sort.** It puts each finding under one of the [words of the report](reading-a-report.md). When it is not sure, it says `unknown`.
5. **Report.** It tells you what it found, what to do next, what it checked and what it left out.

## Checking a website

The tool knocks on the front door of your site two times.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/two-knocks-dark.svg">
  <img src="images/two-knocks-light.svg" width="100%" alt="Comic in two parts. First knock: the shield asks a door marked port 443, can you use the new lock, with post quantum methods? Yes means ready. Second knock: would you still take a visitor with only the old lock? Yes means at risk. This is common, because it lets older visitors in.">
</picture>

A well prepared site often answers yes to both. So you can see `ready` and `at_risk` in the same report, and that is normal. The second answer tells you that older visitors can still come in the old way.

After that it knocks like a newer browser. Such a browser begins with a longer message, because it has a key for the new method in it. That message often comes in two pieces. Some servers, firewalls and load balancers read only the first piece, and then the site fails for these browsers alone. The line `Newer browsers` in the report says if that can happen to yours. See [when newer browsers cannot connect](using.md#when-newer-browsers-cannot-connect).

It also shows the TLS version and the certificate. It does not open your pages, log in or try passwords. An SSH server is only asked for its list of methods, and a mail server only for an encrypted connection. From a login system the tool reads the two public pages that apps read too.

Want to see the parts inside? [How it is built](how-it-is-built.md)
