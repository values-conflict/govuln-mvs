module github.com/values-conflict/govuln-mvs

go 1.26.12

require (
	golang.org/x/mod v0.44.0

	// The one dependency deliberately kept at latest rather than at its MVS floor: this tool's correctness is the scan's correctness, and a stale scanner can silently miss a call path.  Everything else here stays at whatever x/vuln itself requires.
	golang.org/x/vuln v1.11.0
)

require (
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/telemetry v0.0.0-20261209163622-71384a4e5764 // indirect
	golang.org/x/tools v0.54.0 // indirect
)
