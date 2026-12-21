# govuln-mvs

Update `go.mod` just enough to resolve the vulnerabilities [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) can prove your code actually reaches, and nothing more.

```console
$ govuln-mvs             # report: the go.mod lines that would change, and why (touches nothing)
$ govuln-mvs -d          # the same change as a unified diff, like gofmt -d
$ govuln-mvs -w          # write it, re-scan, and repeat until govulncheck is clean
$ govuln-mvs -json       # the report as JSON
$ govuln-mvs -vex triage.vex.json -ignore CVE-2022-41723   # set aside what you have triaged
$ govuln-mvs -w -- -test -tags integration ./cmd/...     # arguments after -- go to govulncheck
$ govulncheck -format json ./... | govuln-mvs -f -       # or feed it an existing stream
```

## Running it

There is nothing to install; from inside the module you want to fix:

```console
$ go run github.com/values-conflict/govuln-mvs@main -w
```

- **`@main` needs no release.**  It follows the branch, which is where the daily update keeps `golang.org/x/vuln` at its latest release, so it also gets the newest scanner.  `@latest` is the newest tag once there is one, and until then the branch's tip; after the first tag it stops following the branch.  For a run that can't change under you, name a commit: `@` and the first 12 characters of its hash.  Don't use `@HEAD`, though git understands it: the go command hands it to the module proxy, which answers from an old snapshot of the repository (often months behind the branch, and sometimes with an error) while it answers branch names and `@latest` correctly.
- **Run it from inside the module**, not with `-C`: `go run` picks the Go it builds with from the go.mod of the directory it is started in, before the tool sees any flag, and a module that needs a newer Go than that is refused (see the notes below).
- **`go run` builds with the Go it selected**, so the tool is never older than the Go that scans, which a binary from `go install` or a package is only as long as it is rebuilt.  Your go.mod is not touched and gains no requirements: with a version suffix `go run` ignores the module it is run in when resolving what to build.
- **`go run` reports every non-zero exit status as 1**, with `exit status 3` on stderr instead.  Anything that tells exit status 3 ("go.mod would change") from 4 ("a person is needed") should run an installed binary: `go install github.com/values-conflict/govuln-mvs@main`, with the Go from `PATH` at least as new as any it will scan.
- **A Go older than the tool's own `go` line (1.26.0, which the scanner's own requirements set) is switched for a newer one before the tool starts**, which the go command picks: normally the newest patch release of the series before the newest series, not the `.0`.  The default scan isn't affected, because it is pinned to your `go` line, but `-stdlib-at running` then judges that Go and not the one you had.

## The report

By default nothing is modified.  The report is a go.mod fragment: valid go.mod syntax showing only the lines that would change, with every advisory behind a change linked in a comment above it and the reason on the line itself.

```
// 14 advisories with a confirmed call path, in 3 modules
// 30 more ignored: the vulnerable code is required or imported but never called

go 1.26.0 // was 1.26; golang.org/x/net@v0.64.0 declares go 1.26.0

require (
	// GO-2022-1059 https://pkg.go.dev/vuln/GO-2022-1059 (CVE-2022-32149) needs v0.3.8, which sets the version: Denial of service via crafted Accept-Language header
	golang.org/x/text v0.44.0 // was v0.3.3; the fix needs only v0.3.8, but golang.org/x/net@v0.64.0 requires more

	// GO-2026-6443 https://pkg.go.dev/vuln/GO-2026-6443 (CVE-2026-84445) needs v1.82.2: Server panic via missing authority or Host headers
	google.golang.org/grpc v1.83.2 // was v1.50.0; v1.83.1 is inside the affected range of GO-2026-6443
)

require (
	golang.org/x/sys v0.50.0 // indirect; was v0.0.0-20210119212857-b64e53b001e4; required by golang.org/x/net@v0.64.0
)
```

(Abridged: the real report has one comment line per advisory.)  Lines with advisories above them are fixes.  Lines without are consequences that MVS forced, and say which module required them.  `-v` adds the call path that makes each advisory reachable.

## What it does and doesn't act on

govulncheck reports at three levels, and only the last one is evidence that you are affected:

| level | meaning | acted on? |
| --- | --- | --- |
| module | a vulnerable module is in your build list | no |
| package | a vulnerable package is imported | no |
| symbol | a call path from your code to the vulnerable function exists | **yes** |

That is the whole point of govulncheck, so this tool refuses to undermine it: advisories without a call path are counted and (with `-v`) listed, but never cause an edit.  Streams that cannot carry call-path information (`-scan module|package`, binary mode) are rejected outright rather than treated as "nothing found".

To set aside an advisory you have triaged:

- `-ignore GO-2023-1571` (or its CVE or GHSA alias; repeatable or comma-separated) for a quick one.
- `-vex triage.vex.json` (repeatable) for a durable one with the reason beside it: an [OpenVEX](https://openvex.dev) document.  Only `not_affected` statements suppress; `affected`, `fixed` and `under_investigation` leave the advisory in play.  A statement may name its vulnerability by name, `@id` URL or alias.  Statements without `products` apply everywhere; with `products` they apply only if a product is this module (`pkg:golang/<module path>`, any version), and if that product lists `subcomponents`, only to advisories in those modules.  Each statement's justification and impact statement travel into the report.

Ignored advisories take no part in choosing versions and are listed in the report, so a suppression is never invisible.  A rule that matches nothing is flagged as stale: always for `-ignore`, and with `-v` for VEX statements (one document often covers more than one build).  A VEX file that can't be read or isn't OpenVEX stops the run before anything is scanned or touched, because skipping it would silently un-suppress what you believe is triaged.

## How the update stays minimal

- **One floor per module.**  Each confirmed advisory has its own earliest fix (govulncheck computes it against the version actually in your build).  A module is raised to the highest of those and no further.
- **Only confirmed advisories can move it.**  That version might itself lie inside another confirmed advisory's affected range, in which case it is moved up to the first version none of them affects.  On the test module `grpc v1.83.1` was the highest per-advisory fix but sits in a second affected range of GO-2026-6443, so the answer is `v1.83.2`.  This used to take a re-scan to discover; the planner now sees it from the advisory data, so the report is right on the first round.
- **Never `@latest`.**  Nothing is upgraded for being old, and modules without a confirmed finding are only touched when MVS forces them.
- **Applied one module at a time.**  `go get a@x b@y` treats both versions as exact and fails when `a@x` itself needs `b > y`.  Applying sequentially and skipping anything an earlier step already satisfied reaches the same go.mod, because MVS only raises and takes the maximum.
- **The go command does the editing.**  Everything goes through `go get`, so graph pruning, `// indirect` comments, go.sum and the go/toolchain lines stay the go command's responsibility.
- **Scan, fix, re-scan (`-w`).**  A new version changes the call graph, so after writing the tool runs govulncheck again until it is clean (`-rounds`, default 5).  The report mode can't do this, because govulncheck can't run against a scratch go.mod, so it describes the first round.
- **Cascades are shown, not hidden.**  A dependency fix can raise the `go` line (`x/net@v0.64.0` declares `go 1.26.0`).  Every line that moved says which module forced it.

## The Go version

Standard library vulnerabilities are fixed by a newer Go, not a newer module.  Go only backports to supported branches, so from an old Go the highest fix can be several minor releases away (go1.22.0 needs go1.26.12 against today's database).

go.mod has two directives for the Go version, and they mean different things:

- `go` is how a go.mod **spells its requirement on the standard library**, just as `require golang.org/x/net v0.7.0` spells one on x/net: "at least this version, because older ones are vulnerable".  MVS carries it to everyone who imports the module.
- `toolchain` is a **suggestion** of what to build with.  It only has an effect when the module is the main module, it is never below the `go` line, and with `GOTOOLCHAIN=auto` (the default) the go command switches to it if the local Go is older.  Importers never see it.

So raising `go` to fix a reachable standard library vulnerability is the same act as raising a `require` for a reachable dependency one, and the only edit that protects anyone downstream.  That is why it is the default, for libraries as much as for binaries.  The `toolchain` line can't do that job: it changes what *you* build with, and an importer will only learn they're exposed by running govulncheck themselves.

It does differ from a `require` bump in two ways, which the report makes visible without treating them as reasons to refuse:

- **It moves more than a version.**  The `go` line also sets the language version and GODEBUG defaults, and an importer's own `go` line must be at least as high as yours, so raising yours ratchets theirs.  A `require` bump never changes how an importer's own code compiles.
- **Go's version axis is shared by the whole ecosystem.**  Within one minor release (`1.22.0` to `1.22.5`) a `go` bump is the analogue of a patch bump.  Across minor releases it is closer to a major bump, because it drops the older Go versions for every importer.  Go forces that on us: it only backports fixes to supported releases, so from an old Go the only fix may be in a newer minor.

Setting `go` and `toolchain` to the same version isn't a third option: the go command removes a toolchain line that has become redundant (equal to, or passed by, the go line).  So there are three choices, picked with `-stdlib-via`:

| value | what it edits | effect |
| --- | --- | --- |
| `go` (default) | the `go` directive | raises the stdlib requirement every importer inherits; a `toolchain` line it passes is removed as redundant |
| `toolchain` | only the `toolchain` directive | you build with the patched Go but keep the floor you declare, and the language version and GODEBUG defaults still come from the `go` line, so a fix in a newer minor release than the go line is fine; right for a binary that wants a patched build without moving its stated minimum, no fix for importers |
| `none` | nothing; reports the advisories as unresolved | for when the Go version is managed outside go.mod, such as the toolchain CI builds with |

**In `go` mode it is the floor that gets judged.**  govulncheck takes a standard library version from the Go that is *running* the scan, not from go.mod, so a finding on its own says "this Go is affected".  A dependency is judged at the version go.mod selects, and the `go` line gets the same treatment: using the affected ranges that come with the advisories, the new line is the lowest version at or above the current one that no confirmed advisory affects, exactly as for a module.  That can stay inside the floor's own release series (a `go 1.21` module scanned on Go 1.22.0 is raised to the 1.21.x that fixes it, not to the 1.22.x fix for the Go that happened to run), or cross a minor release when the floor's series is out of support and nothing was backported.  Advisories that affect only the running Go, not the floor, are listed as unresolved, because no edit to go.mod can fix them: update the Go you build with, or use `-stdlib-via toolchain` to record a patched one.  The `toolchain` line is invisible to importers, so it never counts as satisfying the floor.

**The floor is also scanned with the Go it names.**  Judging the floor only helps if the scan can see the advisories that affect it, and an unpinned scan only finds what affects whichever Go happens to be running: a `go 1.25` floor scanned on a patched newer Go would report nothing at all, although 1.25.x has reachable advisories.  So with `-stdlib-via go` (the default) the scan runs with `GOTOOLCHAIN` pinned to the release the `go` line names (`go 1.25` means `go1.25.0`), which is also how govulncheck reports a binary: by the Go that built it.  The first run downloads that toolchain, the pin applies to the scan only (the go commands that edit go.mod run as configured), and a round that raises the `go` line scans the next one with the new floor.  This flags every `.0` floor, which is noisy but accurate: such a floor allows a build with a Go that has reachable vulnerabilities.  `-stdlib-at running` scans with whatever Go is running instead, and is the default for `-stdlib-via toolchain` and `none`, which are about what you build with.

In `toolchain` mode, and when a stream carries no affected ranges to judge by, the running Go's own fix is used, and "already satisfied" looks at the higher of the two lines, since either makes the go command switch toolchains.  If go.mod already asks for a new enough Go and govulncheck still reports a standard library finding, the vulnerable toolchain is the one *running* (for example `GOTOOLCHAIN=local`): go.mod can't fix that, so it is reported rather than edited.

## Exit status

| code | meaning |
| --- | --- |
| 0 | nothing to fix; with `-w`, everything was fixed (and verified, unless the input came from `-f`) |
| 1 | error; with `-w`, go.mod and go.sum were restored |
| 2 | usage |
| 3 | updates available: go.mod would change (report mode and `-d` only) |
| 4 | confirmed vulnerabilities remain that editing go.mod can't fix: no fix exists, a `replace` decides what is built, the Go toolchain is the problem, `-stdlib-via none`, or `-rounds` ran out |

As a gate, `govuln-mvs` passing means no confirmed, un-ignored vulnerability.  Both 3 and 4 fail it, but 3 means `govuln-mvs -w` can fix it unattended and 4 needs a person.  For auto-bumping, run `-w`, then use `git diff --exit-code go.mod go.sum` to see whether anything changed; the report on stdout makes a good commit or PR body.

## JSON

`-json` prints one document on stdout (progress and notes go to stderr): `status` (`clean`, `updates_available`, `updated`, `unresolved`), `wrote`, `verified`, `targets` (each with its `advisories`, `unfixable`, `blocked` and `conflict`), `changes` (each `fix` or `cascade`, with its `reason`), `no_call_path`, `suppressed` (with the VEX justification and impact when there is one), `unmatched_ignores`, `notes`, and the go.mod `diff`.

## Safety

- Without `-w`, every go command runs against a scratch copy (`-modfile`), so your go.mod and go.sum are never touched.
- With `-w` the tool keeps a snapshot of go.mod and go.sum.  If anything fails partway, they are restored, but only if they still hold what this tool last wrote.  If something else changed them in the meantime they are left alone and the problem is reported.
- Modules that bumping `require` can't fix are reported, not edited: replaced modules (the `replace` decides what is built), the main module itself, and anything absent from the build list.
- go.work is refused (`go get` can't edit workspace members).  Use `GOWORK=off` on a single module for now.
- If the module vendors dependencies, run `go mod vendor` afterwards (the tool says so).

## Continuous integration

This repository runs its own tool on itself, in `.github/workflows/`:

- `ci.yml`: gofmt, `go mod tidy`, vet and the race-enabled tests, plus the live scanner test, on the newest two Go releases and on the one go.mod asks for.
- `update.yml`: daily, and the tool on itself in the way it is meant to be used.  It moves `golang.org/x/vuln` to latest first, so that everything after is judged by the newest scanner; then builds the tool and runs `govuln-mvs -w` on this module, with the newest Go rather than go.mod's because the `go` line is a floor and what matters is what would be built today.  Whatever changed becomes a commit (the report is its message), the branch `update` is force-pushed, `ci.yml` is dispatched on it, and one pull request is opened or updated; a branch whose content is what the last run already left is neither pushed nor tested again.  If something is left that editing go.mod can't fix (exit status 4) the job fails after that, where a person will see it.  The binary is built rather than `go run` because `go run` flattens every non-zero exit status to 1.  It needs the repository setting "Allow GitHub Actions to create and approve pull requests".  A push or a pull request made with the repository token doesn't trigger workflows, but a workflow dispatch is the one event that does, and its checks land on the branch's head commit, which is the pull request's.  The dispatch comes before the pull request is opened and fails the job if it fails, so nothing is proposed that CI wasn't started on.  What the job verifies for itself is only what nothing else can (that the tool builds with the new scanner, and, inside `govuln-mvs -w`, that a re-scan finds the advisories gone); vet, the tests and the live scanner test stay defined once, in `ci.yml`, rather than as a shorter copy here.  There is deliberately no per-pull-request vulnerability gate: the daily run opens the fix, and fails when it can't.

They use `tianon/actions` (`checkout/composite` and `setup-go`) at `@HEAD`.

## Notes

- govulncheck runs in-process through `golang.org/x/vuln/scan`, so no separate binary is needed.  The vulnerability database is still fetched live.
- This module's own go.mod follows the same minimal-version rule with one deliberate exception: `golang.org/x/vuln` is kept at latest, because the tool's correctness is the scan's correctness and a stale scanner can silently miss a call path (`x/vuln v1.1.4` compiles, passes every unit test, and panics on `new(expr)`).  Everything else, including the `go` line, sits at whatever x/vuln itself requires.  `GOVULN_MVS_LIVE=1 go test -run Live` runs the embedded scanner over a module using recent language features, and is worth running whenever x/vuln is bumped.
- Scanning more than one platform: run govulncheck per `GOOS`/`GOARCH` and concatenate the streams into `-f -`.
- Build govuln-mvs with a Go at least as new as any Go it will scan with, which in practice means the newest.  Which standard library is judged is the go command's toolchain selection (`GOTOOLCHAIN`, then the `go` and `toolchain` lines, which can only raise the local Go) and never the compiler's.  But the scanner embedded in the tool type-checks with the `go/types` of the Go that built it, which refuses a package or file written for a newer Go, so a copy asked to scan with a newer Go than built it says so and stops (`built with go1.26.12, but the Go this scan uses is go1.27.5`), where govulncheck alone would report a "mismatch between the Go version used to build govulncheck and the Go version on PATH".
- For the length of a scan the tool puts the toolchain it scans with first on PATH, which is also how `go run` starts what it runs.  The scanner learns which Go to type-check the standard library with by asking the first `go` on PATH in a mode that skips toolchain selection (https://go.dev/issue/68495), so with any other `go` first it is told the wrong Go whenever `GOTOOLCHAIN`, a `go` or `toolchain` line, or the floor pin selects a different one, and fails on the standard library of a Go that is perfectly readable.  This is why how you got the tool doesn't change what it does.
- This tool is for the opposite of being proactive: it raises only what a confirmed call path requires.  A binary that would rather stay ahead of MVS wants `go get -u ./...` (or `-u=patch`), and `go get go@latest toolchain@latest` for the Go version, and there is nothing for this tool to add to those.

## Not yet

See `TODO.md`: go.work support, and applying a Go directive when the Go that is running is pinned to something older than the fix.

## License

Expat (the license SPDX calls MIT); see `LICENSE`.  A built binary also contains BSD-3-Clause code from `golang.org/x/vuln`, `golang.org/x/tools`, `golang.org/x/mod` and friends, whose copyright notices must accompany any binary you redistribute.

## Tests

`go test ./...` is hermetic: the integration tests serve fake modules from a `file://` GOPROXY and pin the module cache, checksum database and toolchain switching, so they need no network and don't depend on today's vulnerability database.  `testdata/` holds trimmed real govulncheck streams.  The diff output is checked against GNU `diff -u`.
