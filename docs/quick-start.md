# Quick start: find, plan, change, check again

You take a small made up bookshop, find its old cryptography, turn the list into tasks, make one change and see that it worked. The bookshop comes with the program. Nothing is sent anywhere, and after step 1 you need no internet.

You need version 0.20.0 or newer, and 0.21.0 for the two short ways that say so. `quantum-check version` shows yours. To update, run `brew upgrade quantum-check` or `scoop update quantum-check`.

## 1. Install it

| Your computer | Do this |
| --- | --- |
| Mac or Linux with [Homebrew](https://brew.sh) | `brew tap cybrsoldier/quantum-check https://github.com/cybrsoldier/quantum-check`, then `brew install cybrsoldier/quantum-check/quantum-check` |
| Windows with [Scoop](https://scoop.sh) | `scoop bucket add quantum-check https://github.com/cybrsoldier/quantum-check`, then `scoop install quantum-check/quantum-check` |
| Any of them, without these | Get the file for your system from [Releases](https://github.com/cybrsoldier/quantum-check/releases) and unpack it |

## 2. Make a copy of the bookshop

You will change a file, so work with a copy.

With Homebrew:

```sh
mkdir quick-start
cd quick-start
cp -R "$(brew --prefix)/share/quantum-check/examples/pebble-books" .
chmod -R u+w pebble-books
cd pebble-books
```

With Scoop, in PowerShell:

```powershell
mkdir quick-start
cd quick-start
Copy-Item -Recurse "$(scoop prefix quantum-check)\examples\pebble-books" .
cd pebble-books
```

With a download, copy the folder `examples/pebble-books` out of it into a new folder, and go into the copy. In the commands below, write the place of the program instead of `quantum-check`, such as `/Users/me/Downloads/quantum-check_0.22.0_darwin_arm64/quantum-check`. A Mac or Windows can warn you the first time, because the files are not signed with Apple or Microsoft yet. You can [check that a download is really ours](using.md#check-that-your-download-is-really-ours).

## 3. Check it

Save the result as a file. It goes beside the shop and not into it:

```sh
quantum-check code --show-paths --format json . > ../before.json
```

The command prints nothing, and it ends with [exit code](using.md#exit-codes-for-scripts) 2. That is no error. It means that the check has finished and has a question for you. In your own project it can also mean that something could not be read. The plan says what, under "Not checked".

To read the list yourself, run `quantum-check code --show-paths .` too. [How to read a report](reading-a-report.md) explains each word.

## 4. Turn the list into tasks

```sh
quantum-check plan ../before.json
```

The plan begins like this:

```text
**3 tasks and 1 question for a person.** One task is one kind of change, with every place that needs it. Start at the top.

- [ ] 1. **now** · Turn off old TLS in `server/nginx.conf` · QC-d823da28
- [ ] 2. **later** · Find out what the RSA key is for in `api/receipts.py` · QC-b55f04ff
- [ ] 3. **later** · Find out what the RSA key is for in `web/login.js` · QC-d7a14e4f
- [ ] 4. **review** · What is MD5 for in `web/login.js`? · QC-2c280f5d
```

Below that, each task says why it has this place in the list, what to do now and what later, which guide helps, and what to look for after the change.

- **now** is weak today. **next** is about data that someone can copy today and open later. **later** can wait, but first find out what the key does. If it encrypts data, change it earlier. Elliptic curves such as P-256 are **next** too, because [NIST ends them first](nist-dates.md).
- **review** is a question that no tool can answer. Open `web/login.js` and look at line 7: here MD5 only makes a name for a picture. So nothing is wrong, and [a comment with the reason](using.md#mark-a-finding-you-have-checked) ends the question.
- `QC-d823da28` is the name of a task. It stays the same when you make the plan again, so you can use it in your own task tool. Another project can have a task with the same name, so write the name of the project beside it.

The plan is Markdown, so you can put it into an issue or a wiki. `--save ../plan.md` saves it as a file. It names your files, so think about who can read it there.

## 5. Make one change

Take the first task. It names the guide `nginx`:

```sh
quantum-check fix nginx
```

The guide says which versions you need, what to change, how to test it and how to undo it. For the bookshop, open `server/nginx.conf` in your editor and change line 4:

```diff
-  ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
+  ssl_protocols TLSv1.2 TLSv1.3;
```

**A short way, from version 0.21.0 on.** For old TLS, the program can prepare this change. In place of your editor, use:

```sh
quantum-check patch --save ../old-tls.patch .
git apply ../old-tls.patch
```

The first command changes no file. Read the patch before you use the second one, which needs Git. [What the patch changes and what not](using.md#turn-old-tls-off-with-a-patch)

**On a real server, now do the test in the guide:** `nginx -t`, load the settings, and make a connection. The bookshop has no running server, so here you go on.

## 6. Check again and compare

```sh
quantum-check code --show-paths --format json . > ../after.json
quantum-check diff --tasks ../before.json ../after.json
```

The first part lists every place that changed. The end says what became of your tasks:

```text
tasks of the old report: 4
  QC-d823da28 · Turn off old TLS in server/nginx.conf · 1 gone
  QC-b55f04ff · Find out what the RSA key is for in api/receipts.py · 1 still there
  QC-d7a14e4f · Find out what the RSA key is for in web/login.js · 1 still there
  QC-2c280f5d · What is MD5 for in web/login.js? · 1 still there
```

**Gone** means that the second check looked there again, and the old setting is not in the file any more. Always check the same folder as the first time, or everything looks gone.

**A short way to see how far you are, from version 0.21.0 on:**

```sh
quantum-check plan --since ../before.json ../after.json
```

This makes a new plan with what is left. At the top it says "1 of 3 tasks done". [What counts as done](using.md#see-how-much-is-done)

## 7. See what happens when a file is left out

A finding can also be missing because nobody looked. Check the shop once more, this time without the nginx file:

```sh
quantum-check code --show-paths --format json --files-as-arguments -- api/receipts.py tools/checksum.go web/login.js > ../part.json
quantum-check diff --tasks ../before.json ../part.json
```

```text
tasks of the old report: 4
  QC-d823da28 · Turn off old TLS in server/nginx.conf · 1 could not recheck
  QC-b55f04ff · Find out what the RSA key is for in api/receipts.py · 1 still there
  QC-d7a14e4f · Find out what the RSA key is for in web/login.js · 1 still there
  QC-2c280f5d · What is MD5 for in web/login.js? · 1 still there
```

Now the first task says **could not recheck**, although you did repair the setting. The second check has not read that file, so it does not say that anything is gone.

## 8. Now your own project

1. Go to the folder of your project and do the same from step 3 on. Save the reports outside of the project, because they describe your systems.
2. Make one change at a time, and run your own tests after each one.
3. When the list is as you want it, let [a check of every pull request](github-action.md) stop only what is new. In other pipelines, a [baseline](using.md#stop-only-on-new-problems-baseline) does the same.

Good to know:

- An empty plan is no proof. The check [misses a lot](accuracy.md), and the part "Not checked" at the end of a plan says what it could not read.
- "Gone" is about the code. It does not show that the new method is in use. For a server, `quantum-check web --authorized www.example.com` looks at that from outside.
- A guide is a starting point. For an important system, let somebody who knows cryptography look at the change.

More about [plans](using.md#turn-a-report-into-tasks) and [comparisons](using.md#see-what-changed-between-two-checks).
