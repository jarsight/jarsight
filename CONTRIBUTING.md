# Contributing to Jarsight

Thanks for helping. Jarsight is a volunteer, non-profit project: bug reports,
new detection rules, documentation and code are all welcome.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Security problems in Jarsight itself go through [SECURITY.md](SECURITY.md),
not public issues.

## Developer Certificate of Origin (DCO)

Jarsight does not use a contributor license agreement. Instead, every commit
must be signed off, certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):
that you wrote the change, or otherwise have the right to submit it under the
project's license.

Sign off by adding `-s` to `git commit`, which appends a line with your name
and email:

```text
Signed-off-by: Your Name <you@example.com>
```

Contributions are accepted under the [Apache License 2.0](LICENSE), like the
rest of the project.

## Development setup

You need [Go](https://go.dev/dl/) 1.27.4 or later and
[golangci-lint](https://golangci-lint.run/) v2.

```sh
make build    # build ./jarsight
make check    # go vet, golangci-lint, tests with the race detector, license notices
make vulncheck # govulncheck: known vulnerabilities in reachable code (network)
make fmt      # format the code
```

`make check` must pass before a pull request is merged.

## Conventions

- Code, comments, commit messages and documentation are in English.
- Commits are small and follow [Conventional Commits](https://www.conventionalcommits.org/):
  `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `build:`...
- Tests are table-driven and run with `go test ./...`.
- The normal test suite never uses the network. Tests that talk to a real
  service are skipped unless an environment variable enables them (for
  example `JARSIGHT_LIVE_OSV=1`).

## Test data: no real APKs

**Never commit real third-party APKs** (or AABs, IPAs, DEX files or native
libraries taken from them) to the repository, not even small ones. They are
copyrighted, and committing them would also point at specific apps.

Tests generate synthetic packages instead, with
`internal/testutil/apkgen`: it writes ZIP archives with binary XML
manifests, resource tables, DEX files and native libraries built from
scratch. `internal/testutil/fixture` builds a complete app that triggers
every analyzer. `go run ./tools/demo-apk -o demo.apk` writes a small demo
app with a few known problems (no secrets), for trying Jarsight and for
testing integrations such as the GitHub Action.

To check a change against real apps, use apps you are entitled to analyze
(for example open source apps from F-Droid) locally, and do not publish
results that name them.

## Detection rules

Every finding Jarsight reports has a rule documented in the catalog,
[`internal/rules/catalog.go`](internal/rules/catalog.go): its severities and
when each applies, what it detects, why it matters and how to fix it. Reports
link each finding to its entry in the
[documentation](https://jarsight.dev/docs/rules/). Tests fail if a rule is
missing from the catalog or reports a severity the catalog does not list.
After changing the catalog or a flag, regenerate the documentation website
with `make docs`.

Detection data lives in JSON files under [`data/`](data/) and is embedded in
the binary. The tests load every rule and run its examples and
counterexamples.

- **Libraries** (`data/libraries.json`): a rule is only accepted if it was
  verified against a real artifact (a Maven Central JAR/AAR, a distribution
  package...). Record which one in the `verified` field, and add examples and
  counterexamples.
- **Libraries by package** (`data/library-packages.json`): for libraries
  without a version string. Check the package against the published JAR or
  AAR and record it in `verified`. If several artifacts share a package, map
  it to the one always present with the others, or leave it out.
- **Secrets imported from gitleaks** (`data/secrets-gitleaks.json`): do not
  edit it; run `go run ./tools/update-secrets` to regenerate it from the
  pinned gitleaks release. Tests check every imported rule against a sample
  generated from its pattern. To cover a format better, add a rule of our
  own to `data/secrets.json`: the tool then leaves out the gitleaks rule it
  duplicates.
- **Secrets** (`data/secrets.json`): only formats with a recognizable prefix
  or structure. Cite the document that defines the format in `source`. Example
  secrets must be fake, contain the word `Fake` where the format allows it,
  and have one character escaped as `\uXXXX` in the raw JSON, so that the
  repository never triggers secret scanners. Tests read the examples from the
  file; never write a secret literally in Go code.
- **Trackers** (`data/exodus-trackers.json`, `data/tweasel-trackers.json`)
  and **JavaScript libraries** (`data/retire-jslibs.json`): do not edit by
  hand. They are regenerated from their sources with
  `go run ./tools/update-trackers` and `go run ./tools/update-jslibs`.
  Corrections to JavaScript library patterns belong upstream, in
  [Retire.js](https://github.com/RetireJS/retire.js). Corrections to tracker signatures belong
  upstream, in the [Exodus Privacy ETIP](https://etip.exodus-privacy.eu.org).

## Licenses of dependencies and data

Jarsight must stay free for anyone to use, including commercially.

- New Go dependencies must use a permissive license: MIT, BSD, Apache-2.0,
  ISC or CC0. **No GPL, LGPL or AGPL code**, not even indirectly. Prefer the
  standard library, and discuss a new dependency in an issue first.
- Data may also be CC-BY 4.0 (with attribution in reports) or, as an approved
  exception, the ODbL for the Exodus tracker database. Data with a
  non-commercial license (for example CC BY-NC) cannot be used.
- After changing dependencies, regenerate the license notices with
  `make notices` (`make check` fails if they are out of date).

## Website

[`site/`](site/) holds the static website served at <https://jarsight.dev> by
Cloudflare Pages (no build command, output directory `site`). It is plain
HTML and CSS: no JavaScript, cookies, analytics or third-party resources.
`site/_headers` sets the security headers. `site/docs/` is generated by
[`tools/gen-docs`](tools/gen-docs/) (`make docs`): edit its templates and
stylesheet, not the generated files. Preview the site locally with
`python3 -m http.server -d site 8000`, and renew the `Expires` field of
`site/.well-known/security.txt` every year.

## Pull requests

- Describe what the change does and why, and link the related issue.
- Add or update tests for every behavior change.
- Update the README when flags, output or detections change, and the
  changelog under "Unreleased".
- Keep unrelated changes in separate pull requests.

## Continuous integration

Every push to `main` and every pull request runs the checks of `make check`
and govulncheck on GitHub Actions (`.github/workflows/ci.yml`); govulncheck
also runs every week and before each release. Actions are pinned to commit
hashes; Dependabot proposes updates for them, the Go modules and the Docker
base images.

## Releasing (maintainers)

1. Refresh the bundled data (`go run ./tools/update-trackers`,
   `go run ./tools/update-jslibs`) and run `make check`.
2. Move the "Unreleased" entries of CHANGELOG.md under the new version and
   date, and commit.
3. Try the release locally with `make snapshot` (needs
   [GoReleaser](https://goreleaser.com)); nothing is published.
4. Update the version shown on the website (`site/index.html`), commit and
   push.
5. Create and push the tag: `git tag -a v0.1.0-alpha.1 -m v0.1.0-alpha.1`
   and `git push origin v0.1.0-alpha.1`. The release workflow
   (`.github/workflows/release.yml`) tests, builds with GoReleaser, attests
   the build provenance and creates a draft release with the CHANGELOG
   entry as notes.
6. Review the draft release and its assets, then publish it.
