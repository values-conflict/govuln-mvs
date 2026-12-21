<!-- remove from file when complete; keep a double space between TODO entries so they're more readable / digestible -->
<!-- sub-bullets (2-space indent, `-`, cuddled -- no blank line between parent and sub-bullets, nor between sibling sub-bullets) are for related side notes subordinate to the main item but distinct enough to stand alone -- use a semicolon continuation for the same thought, a sub-bullet for a related angle, and a new top-level entry for a separate concern -->

- go.work support: a workspace is refused today (`go get` can't edit workspace members), so a monorepo has to be run one module at a time with `GOWORK=off`.  First step is to do that for it: run the whole pipeline on each `use`d module with `GOWORK=off`, one report per module (JSON as a list, exit status the worst of them)
  - members that depend on each other only through the workspace can't resolve with `GOWORK=off`; report those as unresolved (exit 4) rather than guessing
  - never run `go work sync`: it pushes the workspace-wide MVS maximum back into every member's go.mod, which is exactly the non-minimal bump this tool exists to avoid
  - later, workspace-aware: scan once in workspace mode (govulncheck honors go.work), attribute each finding to the member whose code reaches it (the module of the last frame in the call path), and edit only that member's go.mod
  - the go.mod fragment is currently one file's worth of changes, so a workspace report needs a section per member
  - a member's bump can be moot when another member already pulls the module higher (the workspace build list is the maximum over all members), so the plan has to be computed against the workspace build list rather than each member alone

- applying the `go` or `toolchain` directive fails when the running Go is older than the fix and can't switch to it: `go get go@1.26.12` under `GOTOOLCHAIN=go1.26.0` (or `local`) stops with "updating go.mod requires go >= 1.26.12", and report mode, which should always be able to say what it would do, exits 1 with that raw error.  Fall back to `go mod edit -go=` / `-toolchain=` (a pure text edit that only ever raises), dropping a toolchain line the go line passes
  - separately, in report mode's `-modfile` scratch copy, `go1.25.0+auto` switching to a newer toolchain fails with "-modfile cannot be used with commands that ignore the current module"; the same fallback sidesteps it
