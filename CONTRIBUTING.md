# Contributing to Vossken server

Thank you for helping! This page tells you how we work, so that your change can be merged without
surprises. Please read it before you start. Changes that don't follow it can't be merged, even if
the code works.

**On this page**

1. [The way from idea to merge](#the-way-from-idea-to-merge)
2. [Building and testing](#building-and-testing)
3. [Where your code belongs](#where-your-code-belongs)
4. [Rules this code follows](#rules-this-code-follows)
5. [Common changes, step by step](#common-changes-step-by-step)
6. [Tests](#tests)
7. [Code style](#code-style)
8. [What we can't merge](#what-we-cant-merge)
9. [Checklist for your pull request](#checklist-for-your-pull-request)

> [!IMPORTANT]
> Did you find a security problem? Please don't open an issue. Report it privately, as described in the
> [security policy](SECURITY.md).

## The way from idea to merge

1. **Talk to us first.** For anything bigger than a small fix, open an issue. This is a must for changes to
   the API, logins and the database.
2. **Create a branch from `alpha`.** Call it `feature/<name>` or `fix/<name>`. Keep it to one topic.

   ```sh
   git switch alpha && git pull && git switch -c feature/my-change
   ```

3. **Write the code and its tests.**
4. **Run `make check`.**
5. **Open a pull request against `alpha`**, never against `main`. Say what changes and why.
6. **Agree to the [Contributor License Agreement](CLA.md).** You do this once, with a comment in your first
   pull request. You keep the copyright to your work.

| Branch | What it's for |
|---|---|
| `main` | Released versions. It only gets merges from `alpha` |
| `alpha` | Finished work comes together here |
| `feature/…`, `fix/…` | One piece of work. Deleted after the merge |

## Building and testing

You need Go 1.26, and Docker if you want to build the image.

The server shares the `protocol` package with [vossken_core](https://github.com/devlancehq/vossken_core). Go downloads
the right version by itself, `go.mod` says which one.

Install the tool that looks for known security problems, and check that everything works:

```sh
go install golang.org/x/vuln/cmd/govulncheck@latest
make check
```

| Command | What it does |
|---|---|
| `make check` | Formatting, tests and known security problems in libraries |
| `make lint` | Extra style checks with golangci-lint |
| `make fuzz` | Sends random data to the code that reads requests. Run it longer with `FUZZTIME=5m make fuzz` |
| `make build` | Builds the program for your computer: `bin/vossken` |
| `make image-local` | Builds the Docker image for your computer: `vossken-server:latest` |
| `make image-test` | Builds the image, starts it and tries it out |
| `make image` | Builds the image for linux/amd64 and linux/arm64 |

### Working on the core at the same time

If your change needs an unreleased core, put both repositories next to each other. Create a file called `go.work` in the
folder that contains them. Then Go uses your copy of the core. Don't commit this file.

```
go 1.26.1

toolchain go1.26.12

use (
	./vossken_core
	./vossken_server
)
```

The checks on GitHub don't see your copy. So the core has to be released first. Then take over the new version with
`go get github.com/devlancehq/vossken_core@v1.2.0`.

### Publish a version

Only a version tag publishes something. The tag decides what it becomes:

| Tag | What it is | The commit must be on |
|---|---|---|
| `v1.2.0` | A release. The image also becomes `latest` | `main` |
| `v1.2.0-beta.1` | A pre-release for testing. `-alpha.1` and `-rc.1` work, too | `alpha` |

```sh
git tag v1.2.0-beta.1 alpha
git push origin v1.2.0-beta.1
```

Before you create the tag, write the new version into `README.md`, `docs/self-hosting.md` and `docker-compose.yml`, so
people download the right one.

GitHub then runs all checks again. If they pass, it uploads the image to `ghcr.io/devlancehq/vossken-server` and
creates a release with the programs for Linux.

## Where your code belongs

A request goes through the server like this:

```mermaid
flowchart LR
  D["Device"] --> A["<b>api</b><br>reads the request"]
  A --> B["<b>auth</b><br>who is it?"]
  A --> P["<b>policy</b><br>what is allowed?"]
  A --> S["<b>store</b><br>saves and loads"]
  S --> Q["<b>store/sqlite</b><br>the database"]
```

| Package | Its job | It must never |
|---|---|---|
| `api` | Reads requests, checks sizes and access, limits failed attempts, writes answers | Contain database code |
| `auth` | Logins, tokens and signatures | Keep a token itself. Only its hash is stored |
| `invite` | Creates and checks invites | Show an invite a second time |
| `policy` | Who may create a vault, and how big it can be | Be skipped by another package |
| `store` | Describes what a database has to do | Know a certain database |
| `store/sqlite` | Our database | Behave differently from what `store` describes |
| `config` | Settings | Guess a value if one is wrong |
| `tlsutil` | The server's key, certificate and pin | Make a new key if one is there |
| `cmd/vossken` | The program and its commands | Contain logic that belongs in a package |

What the server and the devices say to each other is defined in `protocol`, in the core. If you want to change
that, start there.

The packages are public on purpose, so others can build on them. Changing a public function can break their code.

## Rules this code follows

1. **The server can't read anything.** It stores only encrypted data and what it needs to sync. It must never import
   the core's `crypto` or `vault`. The test `TestImportRule` makes sure of it.
2. **No encryption of our own.**
3. **If in doubt, refuse.** A failed check is an error. The server never goes on with something weaker.
4. **Quiet logs.** They never contain headers, tokens, invites, request bodies, public keys, vault IDs or IP addresses.
   There is no tracking.
5. **No open sign-up.** It's `invite` or `closed`.
6. **Don't reveal which vaults exist.** An unknown vault ID gets an answer like a real one.
7. **Settings come only from flags and environment variables.** There is no config file and no admin page.
8. **Old apps keep working.** If a request or an answer changes, it needs a new API version.
9. **No new libraries** without an issue first. `TestImportRule` has the list of allowed ones.

## Common changes, step by step

**A new setting**

1. Add it to `config/config.go` with a safe normal value and a clear description.
2. Test valid and invalid values.
3. Add it to the [guide](docs/self-hosting.md#settings).

**Something new in the database**

1. Describe it in `store/store.go`.
2. Add a test for it to `store/storetest`. Every database has to pass these tests.
3. Build it in `store/sqlite`.
4. If the tables change, add an update step. Never change one that was already released.

**A new request**

1. Define it in `protocol`, in the core. This is a pull request of its own.
2. Add it to `api`, with a size limit and a check of who may call it.
3. Test that it also refuses what it should refuse.
4. Add it to the fuzz test if it reads a new kind of body.

## Tests

Every change needs tests. For a bug fix, write a test that fails without your fix.

- Test the bad cases too: a wrong signature, an old token, a request that's too big.
- Everything about the database is tested in `store/storetest`.
- If you change the image or the start of the server, run `make image-test`.
- Never use real invites, tokens or keys in tests or issues.

## Code style

- `gofmt` and `go vet` decide. `make lint` should be clean, too.
- If you have to switch off a lint warning with `nolint`, name the rule and the reason.
- Comments say **why**, in plain words that a new person understands.
- Commit messages say what the change does: "Add …", "Fix …".

## What we can't merge

- Anything that breaks one of the [rules above](#rules-this-code-follows)
- Code that lets the server read or decrypt vaults
- Logs with private data, or tracking
- Database code outside of `store`
- Changes without tests, or if `make check` fails
- A changed request or answer without a new API version
- New libraries that we haven't talked about
- Several topics in one pull request
- Work from someone who hasn't agreed to the [Contributor License Agreement](CLA.md)

If something here stops you, don't give up. Ask in the issue, and we'll find a way together.

## Checklist for your pull request

```sh
make check
make lint
```

- [ ] My branch started from `alpha`, and the pull request goes to `alpha`
- [ ] It has one topic
- [ ] There are tests for my change
- [ ] The [guide](docs/self-hosting.md) is still right
- [ ] There are no secrets or real data in the code and tests
- [ ] I agreed to the [CLA](CLA.md)

## License

Vossken server is licensed under the [AGPL-3.0](LICENSE). Your contribution will be, too.
The [CLA](CLA.md) also allows Devlance to publish it under other licenses, for example in app stores. The license of a new library
must fit it, and its text goes into [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
