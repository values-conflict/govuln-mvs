<!-- remove from file when complete; keep a double space between TODO entries so they're more readable / digestible -->
<!-- sub-bullets (2-space indent, `-`, cuddled -- no blank line between parent and sub-bullets, nor between sibling sub-bullets) are for related side notes subordinate to the main item but distinct enough to stand alone -- use a semicolon continuation for the same thought, a sub-bullet for a related angle, and a new top-level entry for a separate concern -->

- go.work support: a workspace is refused today (`go get` can't edit workspace members), so a monorepo has to be run one module at a time with `GOWORK=off`.  First step is to do that for it: run the whole pipeline on each `use`d module with `GOWORK=off`, one report per module (JSON as a list, exit status the worst of them)
  - members that depend on each other only through the workspace can't resolve with `GOWORK=off`; report those as unresolved (exit 4) rather than guessing
  - never run `go work sync`: it pushes the workspace-wide MVS maximum back into every member's go.mod, which is exactly the non-minimal bump this tool exists to avoid
  - later, workspace-aware: scan once in workspace mode (govulncheck honors go.work), attribute each finding to the member whose code reaches it (the module of the last frame in the call path), and edit only that member's go.mod
  - the go.mod fragment is currently one file's worth of changes, so a workspace report needs a section per member
  - a member's bump can be moot when another member already pulls the module higher (the workspace build list is the maximum over all members), so the plan has to be computed against the workspace build list rather than each member alone
