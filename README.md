# govuln-mvs

Update `go.mod` just enough to resolve the vulnerabilities [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) can prove your code actually reaches, and nothing more.

```console
$ govuln-mvs             # report: the go.mod lines that would change, and why (touches nothing)
$ govuln-mvs -d          # the same change as a unified diff, like gofmt -d
$ govuln-mvs -w          # write it, re-scan, and repeat until govulncheck is clean
$ govuln-mvs -json       # the report as JSON
$ govuln-mvs -w -- -test -tags integration ./cmd/...     # arguments after -- go to govulncheck
$ govulncheck -format json ./... | govuln-mvs -f -       # or feed it an existing stream
```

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

To set aside an advisory you have triaged, use `-ignore GO-2023-1571` (or its CVE or GHSA alias; repeatable or comma-separated).  Ignored advisories take no part in choosing versions and are listed in the report, so a suppression is never invisible, and an `-ignore` that matches nothing is flagged as stale.

## How the update stays minimal

- **One floor per module.**  Each confirmed advisory has its own earliest fix (govulncheck computes it against the version actually in your build).  A module is raised to the highest of those and no further.
- **Only confirmed advisories can move it.**  That version might itself lie inside another confirmed advisory's affected range, in which case it is moved up to the first version none of them affects.  On the test module `grpc v1.83.1` was the highest per-advisory fix but sits in a second affected range of GO-2026-6443, so the answer is `v1.83.2`.  This used to take a re-scan to discover; the planner now sees it from the advisory data, so the report is right on the first round.
- **Never `@latest`.**  Nothing is upgraded for being old, and modules without a confirmed finding are only touched when MVS forces them.
- **Applied one module at a time.**  `go get a@x b@y` treats both versions as exact and fails when `a@x` itself needs `b > y`.  Applying sequentially and skipping anything an earlier step already satisfied reaches the same go.mod, because MVS only raises and takes the maximum.
- **The go command does the editing.**  Everything goes through `go get`, so graph pruning, `// indirect` comments, go.sum and the go/toolchain lines stay the go command's responsibility.
- **Scan, fix, re-scan (`-w`).**  A new version changes the call graph, so after writing the tool runs govulncheck again until it is clean (`-rounds`, default 5).  The report mode can't do this, because govulncheck can't run against a scratch go.mod, so it describes the first round.
- **Cascades are shown, not hidden.**  A dependency fix can raise the `go` line (`x/net@v0.64.0` declares `go 1.26.0`).  Every line that moved says which module forced it.

## The Go version

Standard library vulnerabilities are fixed by a newer Go, not a newer module.  Go only backports to supported branches, so from an old Go the highest fix can be several minor releases away (go1.22.0 needs go1.26.12 against today's database).  Three ways to act on that, chosen with `-stdlib-via`:

| value | what it edits | right for |
| --- | --- | --- |
| `go` (default) | the `go` directive | an application whose `go` line tracks the Go it is built with |
| `toolchain` | only the `toolchain` directive | an application that wants the fix without changing its minimum Go version, language version or GODEBUG defaults |
| `none` | nothing; reports the advisories as unresolved | a library |

The reasoning for libraries: your importers build with their own toolchain, and a `toolchain` line in a dependency is ignored (it only has an effect in the main module), so no line in a library's go.mod can fix anyone's binary.  Raising its `go` line does nothing but force every importer to upgrade Go, and changes the library's own language version.  What fixes it is the toolchain the library is built and tested with, which lives in CI, not in go.mod.  `toolchain` is the least harmful of the edits for a library, but it protects only the library's own test binaries.

If go.mod already asks for a new enough Go and govulncheck still reports a standard library finding, the vulnerable toolchain is the one *running* (for example `GOTOOLCHAIN=local`).  go.mod can't fix that, so it is reported rather than edited.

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

`-json` prints one document on stdout (progress and notes go to stderr): `status` (`clean`, `updates_available`, `updated`, `unresolved`), `wrote`, `verified`, `targets` (each with its `advisories`, `unfixable`, `blocked` and `conflict`), `changes` (each `fix` or `cascade`, with its `reason`), `no_call_path`, `suppressed`, `unmatched_ignores`, `notes`, and the go.mod `diff`.

## Safety

- Without `-w`, every go command runs against a scratch copy (`-modfile`), so your go.mod and go.sum are never touched.
- With `-w` the tool keeps a snapshot of go.mod and go.sum.  If anything fails partway, they are restored, but only if they still hold what this tool last wrote.  If something else changed them in the meantime they are left alone and the problem is reported.
- Modules that bumping `require` can't fix are reported, not edited: replaced modules (the `replace` decides what is built), the main module itself, and anything absent from the build list.
- go.work is refused (`go get` can't edit workspace members).  Use `GOWORK=off` on a single module for now.
- If the module vendors dependencies, run `go mod vendor` afterwards (the tool says so).

## Notes

- govulncheck runs in-process through `golang.org/x/vuln/scan`, so no separate binary is needed.  The vulnerability database is still fetched live.
- This module's own go.mod is at the floor, not at latest: `golang.org/x/vuln v1.2.0` is the oldest release that analyzes current Go correctly (v1.1.4 and older panic or fail to build), which fixes `go 1.25.0` and the rest.  `GOVULN_MVS_LIVE=1 go test -run Live` guards that floor; raise it deliberately, not by habit.
- Scanning more than one platform: run govulncheck per `GOOS`/`GOARCH` and concatenate the streams into `-f -`.

## Not yet

- **go.work.**  Needs per-member handling: run on each `use`d module with `GOWORK=off`, which can't resolve members that only the workspace provides.
- **VEX.**  `-ignore` has no durable place to record *why*.  An OpenVEX reader would feed the same ignore set, carrying each statement's justification into the report.

## License

Expat (the license SPDX calls MIT); see `LICENSE`.  A built binary also contains BSD-3-Clause code from `golang.org/x/vuln`, `golang.org/x/tools`, `golang.org/x/mod` and friends, whose copyright notices must accompany any binary you redistribute.

## Tests

`go test ./...` is hermetic: the integration tests serve fake modules from a `file://` GOPROXY and pin the module cache, checksum database and toolchain switching, so they need no network and don't depend on today's vulnerability database.  `testdata/` holds trimmed real govulncheck streams.  The diff output is checked against GNU `diff -u`.
