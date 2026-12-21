// Command govuln-mvs updates go.mod just enough to resolve the vulnerabilities
// govulncheck can prove your code actually reaches.
//
// It raises each vulnerable module to the lowest version that fixes every
// advisory with a confirmed call path, and raises the go (or toolchain)
// directive only when a standard library fix requires it.  Advisories that
// govulncheck reports only because a vulnerable module is required or a
// vulnerable package is imported are deliberately ignored.
package main

import (
	"context"
	"flag"
	"fmt"
	"go/version"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
	"golang.org/x/vuln/scan"
)

const usage = `usage: govuln-mvs [flags] [-- govulncheck-args...]

govuln-mvs runs govulncheck and works out the smallest go.mod changes that fix
every vulnerability with a confirmed call path from your code.  Findings
without a known call path (vulnerable module required, or package imported, but
never called) are ignored.

By default it only reports, as a go.mod fragment: just the lines that would
change, each with the advisories behind it in comments above and the reason on
the line itself.  Nothing is modified until you pass -w.

With no arguments it scans ./... in the current module.  To pass flags to
govulncheck, put them after "--":

    govuln-mvs -w -- -test -tags integration ./cmd/...

Exit status:
    0  nothing to fix (with -w: everything fixed, and verified unless -f)
    1  error (with -w, go.mod and go.sum are restored)
    2  usage
    3  updates available: go.mod would change (report and -d only)
    4  confirmed vulnerabilities remain that editing go.mod can't fix

Flags:
`

const (
	exitOK         = 0
	exitError      = 1
	exitUsage      = 2
	exitUpdates    = 3
	exitUnresolved = 4
)

type options struct {
	dir      string
	write    bool
	diff     bool
	json     bool
	file     string
	ignore   []string
	vex      []string
	via      stdlibVia
	stdlibAt string // "", atFloor or atRunning; "" means the default for via
	rounds   int
	verbose  bool
	scanArgs []string
}

func main() {
	var o options
	var via string
	fs := flag.NewFlagSet("govuln-mvs", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.dir, "C", "", "run in `dir` instead of the current directory")
	fs.BoolVar(&o.write, "w", false, "write go.mod and go.sum, then re-scan and repeat until govulncheck is clean; without it nothing is modified")
	fs.BoolVar(&o.diff, "d", false, "print a unified diff of go.mod instead of the report, like gofmt -d")
	fs.BoolVar(&o.json, "json", false, "print the report as JSON instead of a go.mod fragment")
	fs.StringVar(&o.file, "f", "", "read the output of govulncheck -format json from `file` (\"-\" for stdin) instead of running govulncheck; nothing is re-scanned afterwards")
	fs.Func("ignore", "ignore an advisory by Go vulnerability ID or alias (GO-2023-1571, CVE-2022-41723, GHSA-...); repeatable, or comma-separated", func(s string) error {
		o.ignore = append(o.ignore, s)
		return nil
	})
	fs.Func("vex", "ignore the advisories an OpenVEX document marks not_affected (other statuses suppress nothing; statements without products apply everywhere); repeatable", func(s string) error {
		o.vex = append(o.vex, s)
		return nil
	})
	fs.StringVar(&via, "stdlib-via", string(defaultStdlibVia), "how to fix standard library advisories: \"go\" raises the go directive, which is how go.mod spells its standard library requirement and reaches importers like any require line (it also moves the language version and GODEBUG defaults); \"toolchain\" raises only the toolchain directive, what you build with, which importers never see; \"none\" leaves go.mod alone and reports them")
	fs.StringVar(&o.stdlibAt, "stdlib-at", "", "which Go the standard library is judged at: \"floor\" scans with the Go your go line names (GOTOOLCHAIN=go1.25.0 for go 1.25), so the floor is judged the way every dependency is, and a vulnerable floor is found even when the Go you run is patched; \"running\" scans with whatever Go is running, which only finds what affects that one.  Default: floor with -stdlib-via go, running otherwise")
	fs.IntVar(&o.rounds, "rounds", 5, "maximum scan-fix-rescan rounds with -w; a fix can change the call graph, so the scan repeats until clean")
	fs.BoolVar(&o.verbose, "v", false, "also show the call path behind each advisory, the ignored no-call-path advisories, and each go command run")
	switch err := fs.Parse(os.Args[1:]); {
	case err == flag.ErrHelp:
		os.Exit(exitOK)
	case err != nil:
		os.Exit(exitUsage)
	}
	o.scanArgs = fs.Args()
	o.via = stdlibVia(via)

	usageErr := func(msg string) {
		fmt.Fprintf(os.Stderr, "govuln-mvs: %s\n", msg)
		os.Exit(exitUsage)
	}
	switch {
	case o.via != viaGo && o.via != viaToolchain && o.via != viaNone:
		usageErr(fmt.Sprintf("-stdlib-via must be \"go\", \"toolchain\" or \"none\", not %q", via))
	case o.file != "" && len(o.scanArgs) > 0:
		usageErr("-f reads an existing stream; govulncheck arguments after -- have no effect")
	case o.rounds < 1:
		usageErr("-rounds must be at least 1")
	case o.stdlibAt != "" && o.stdlibAt != atFloor && o.stdlibAt != atRunning:
		usageErr(fmt.Sprintf("-stdlib-at must be %q or %q, not %q", atFloor, atRunning, o.stdlibAt))
	case o.stdlibAt != "" && o.file != "":
		usageErr("-stdlib-at chooses which Go govuln-mvs scans with; -f reads a scan that has already been made")
	case o.diff && o.json:
		usageErr("-d and -json are different output formats; pick one (the JSON report includes the diff)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, &o, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// scanFunc produces the confirmed findings for the module as it is right now.
type scanFunc func(context.Context) (*scanResult, error)

func (o *options) scanner(stdin io.Reader, stderr io.Writer) scanFunc {
	if o.file != "" {
		return func(context.Context) (*scanResult, error) {
			r := stdin
			if o.file != "-" {
				f, err := os.Open(o.file)
				if err != nil {
					return nil, err
				}
				defer f.Close()
				r = f
			}
			return readStream(r)
		}
	}
	args := o.scanArgs
	if len(args) == 0 {
		args = []string{"./..."}
	}
	if o.dir != "" {
		args = append([]string{"-C", o.dir}, args...)
	}
	return func(ctx context.Context) (*scanResult, error) {
		return runGovulncheck(ctx, args, stderr)
	}
}

// runGovulncheck runs govulncheck in-process through golang.org/x/vuln/scan and
// decodes its JSON stream as it is produced.
func runGovulncheck(ctx context.Context, args []string, stderr io.Writer) (*scanResult, error) {
	pr, pw := io.Pipe()
	cmd := scan.Command(ctx, append([]string{"-format", "json"}, args...)...)
	cmd.Stdin = strings.NewReader("") // only consulted by govulncheck's convert mode
	cmd.Stdout = pw
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	type decoded struct {
		res *scanResult
		err error
	}
	done := make(chan decoded, 1)
	go func() {
		res, err := readStream(pr)
		io.Copy(io.Discard, pr) // govulncheck must never block on a full pipe
		done <- decoded{res, err}
	}()

	werr := cmd.Wait()
	pw.Close()
	d := <-done
	if werr != nil {
		return nil, fmt.Errorf("govulncheck: %w", werr)
	}
	return d.res, d.err
}

func run(ctx context.Context, o *options, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "govuln-mvs: %v\n", err)
		return exitError
	}

	g, err := newGoTool(ctx, o.dir)
	if err != nil {
		return fail(err)
	}
	originalRaw, err := os.ReadFile(g.gomod)
	if err != nil {
		return fail(err)
	}
	original, err := g.readMod()
	if err != nil {
		return fail(err)
	}

	// Without -w every go command is pointed at a scratch copy with -modfile, so
	// the real files are never touched.  With -w the edits are made in place and
	// a snapshot lets any failure put the originals back.
	//
	// The scratch copy is made only after the scan (which must see the real
	// files), so a scanner that crashes outright can't leave one behind.
	var snap *snapshot
	var scratch string
	defer func() {
		if scratch != "" {
			os.RemoveAll(scratch)
		}
	}()
	useScratchCopy := func() error {
		tmp, err := os.MkdirTemp("", "govuln-mvs-")
		if err != nil {
			return err
		}
		scratch = tmp
		for _, name := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(filepath.Dir(g.gomod), name))
			if err != nil {
				if name == "go.sum" && os.IsNotExist(err) {
					continue
				}
				return err
			}
			if err := os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
				return err
			}
		}
		g.modfile = filepath.Join(tmp, "go.mod")
		return nil
	}
	if o.write {
		if snap, err = takeSnapshot(g.gomod); err != nil {
			return fail(err)
		}
		g.afterGet = snap.note
	}
	rollback := func(cause error) int {
		if snap == nil {
			return fail(cause)
		}
		if rerr := snap.restore(); rerr != nil {
			fmt.Fprintf(stderr, "govuln-mvs: %v\n", cause)
			return fail(fmt.Errorf("could not fully restore go.mod/go.sum: %w", rerr))
		}
		fmt.Fprintf(stderr, "govuln-mvs: %v\ngovuln-mvs: go.mod and go.sum restored to their original state\n", cause)
		return exitError
	}

	// A new version changes the call graph, so after writing we scan again until
	// clean.  That needs govulncheck run against the real files, which is only
	// possible when we run it ourselves and are allowed to write.
	rescan := o.file == "" && o.write
	scan := o.scanner(stdin, stderr)
	if o.file == "" && o.scansAtFloor() {
		scan = scanAtFloor(g, stderr, scan)
	}
	ignores := newIgnoreSet(o.ignore)
	mainModule := ""
	if original.Module != nil {
		mainModule = original.Module.Mod.Path
	}
	for _, path := range o.vex {
		rules, err := loadVEX(path, mainModule)
		if err != nil {
			return fail(err)
		}
		ignores.add(rules...)
	}
	progress := io.Discard
	if o.verbose || o.write {
		progress = stderr
	}

	cum := newCumulative()
	suppressedSeen := map[[2]string]bool{}
	var (
		suppressedAll []suppressed
		lastRes       *scanResult
		stuck         bool
		exhausted     bool
	)
	for round := 1; ; round++ {
		if o.file == "" {
			if round == 1 {
				fmt.Fprintln(stderr, "govuln-mvs: running govulncheck...")
			} else {
				fmt.Fprintf(stderr, "govuln-mvs: round %d: re-running govulncheck on the updated go.mod...\n", round)
			}
		}
		res, err := scan(ctx)
		if err != nil {
			return rollback(err)
		}
		if !o.write && g.modfile == "" {
			if err := useScratchCopy(); err != nil {
				return fail(err)
			}
		}
		ignores.filter(res)
		for _, s := range res.Suppressed {
			if k := [2]string{s.ID, s.Module}; !suppressedSeen[k] {
				suppressedSeen[k] = true
				suppressedAll = append(suppressedAll, s)
			}
		}
		mod, err := g.readMod()
		if err != nil {
			return rollback(err)
		}
		rs, err := resolve(ctx, g, mod, buildPlan(res), res.GoVersion, o.via)
		if err != nil {
			return rollback(err)
		}
		cum.add(rs)
		lastRes = res

		actionable := false
		for _, r := range rs {
			if r.Blocked == "" && r.Fixed != "" {
				actionable = true
			}
		}
		if !actionable {
			break
		}
		ran, err := applyTargets(ctx, g, rs, o.via, progress)
		if err != nil {
			return rollback(err)
		}
		if !rescan {
			break
		}
		if ran == 0 {
			// Nothing left that go.mod can change, yet findings persist.
			stuck = true
			break
		}
		if round >= o.rounds {
			exhausted = true
			break
		}
	}

	afterRaw, err := os.ReadFile(modPath(g))
	if err != nil {
		return rollback(err)
	}
	after, err := g.readMod()
	if err != nil {
		return rollback(err)
	}

	rep := &report{
		Wrote:            o.write,
		ScannerGoVersion: lastRes.GoVersion,
		Targets:          cum.targets(),
		Suppressed:       suppressedAll,
		UnmatchedIgnores: ignores.unmatched(!o.verbose),
		NoCallPath:       lastRes.Ignored,
		Diff:             unifiedDiff("a/go.mod", "b/go.mod", string(originalRaw), string(afterRaw)),
	}
	byModule := map[string]*reportTarget{}
	for _, t := range rep.Targets {
		byModule[t.Module] = t
	}
	cs := diffMod(original, after)
	rep.Changes = explainChanges(ctx, g, cs, byModule)
	if rep.Targets == nil {
		rep.Targets = []*reportTarget{}
	}
	if rep.Changes == nil {
		rep.Changes = []reportChange{}
	}
	for _, u := range rep.UnmatchedIgnores {
		fmt.Fprintf(stderr, "govuln-mvs: note: %s matched no confirmed finding; is it stale?\n", u)
	}

	unresolved := false
	for _, t := range rep.Targets {
		unresolved = unresolved || t.unresolved()
	}
	switch {
	case stuck:
		unresolved = true
		rep.Notes = append(rep.Notes, "govulncheck still reports the findings above although go.mod already asks for their fixed versions; nothing more can be done by editing go.mod")
	case exhausted:
		unresolved = true
		rep.Notes = append(rep.Notes, fmt.Sprintf("stopped after %d rounds with confirmed findings remaining (see -rounds)", o.rounds))
	case o.write && !rescan && len(cs) > 0:
		rep.Notes = append(rep.Notes, "the result was not re-scanned (input came from -f); run govulncheck to verify")
	case o.write && rescan && !unresolved:
		rep.Verified = true
	}
	if o.write && len(cs) > 0 {
		if _, err := os.Stat(filepath.Join(filepath.Dir(g.gomod), "vendor", "modules.txt")); err == nil {
			rep.Notes = append(rep.Notes, "this module vendors its dependencies; run `go mod vendor` to bring vendor/ up to date")
		}
	}

	code := exitOK
	switch {
	case unresolved:
		rep.Status, code = statusUnresolved, exitUnresolved
	case !o.write && len(cs) > 0:
		rep.Status, code = statusUpdatesAvailable, exitUpdates
	case o.write && len(cs) > 0:
		rep.Status = statusUpdated
	default:
		rep.Status = statusClean
	}

	switch {
	case o.json:
		if err := writeJSON(stdout, rep); err != nil {
			return fail(err)
		}
	case o.diff:
		fmt.Fprint(stdout, rep.Diff)
	default:
		writeFragment(stdout, rep, after, o.verbose)
	}
	return code
}

// modPath is the go.mod this run is operating on: the scratch copy when
// reporting, the real file when writing.
func modPath(g *goTool) string {
	if g.modfile != "" {
		return g.modfile
	}
	return g.gomod
}

// explainChanges says, for each go.mod change, whether it is a fix we asked for
// or a consequence of one, and names what forced it.  The go line deserves
// particular care: a dependency fix can raise it, and you should be able to see
// which one did.
func explainChanges(ctx context.Context, g *goTool, cs []change, targets map[string]*reportTarget) []reportChange {
	newVersion := map[string]string{}
	var changed []string
	for _, c := range cs {
		if c.Name != "go" && c.Name != "toolchain" && c.New != "" {
			changed = append(changed, c.Name)
			newVersion[c.Name] = c.New
		}
	}
	var infos map[string]*moduleInfo
	var edges [][2]string
	if len(cs) > 0 {
		// Best effort: these only improve the wording of the reasons.
		infos, _ = g.listModules(ctx, changed...)
		edges, _ = g.graph(ctx)
	}

	// requiredBy finds a changed module whose new version asks for path@ver.
	requiredBy := func(path, ver string) string {
		var from []string
		for _, e := range edges {
			if e[1] != path+"@"+ver {
				continue
			}
			if p, v, ok := strings.Cut(e[0], "@"); ok && newVersion[p] == v {
				from = append(from, e[0])
			}
		}
		sort.Strings(from)
		if len(from) == 0 {
			return ""
		}
		return from[0]
	}
	adIDs := func(t *reportTarget) []string {
		var ids []string
		for _, a := range t.Advisories {
			ids = append(ids, a.ID)
		}
		return ids
	}

	var out []reportChange
	for _, c := range cs {
		rc := reportChange{Name: c.Name, Old: c.Old, New: c.New, Kind: "cascade"}
		switch c.Name {
		case "go", "toolchain":
			if c.New == "" {
				// The go command drops a toolchain line once the go line passes it.
				rc.Reason = "redundant once the go directive reaches it"
				break
			}
			have := c.New
			if c.Name == "go" {
				have = "go" + have
			}
			if std := targets[stdlibModule]; std != nil && std.Target != "" && c.New != "" && version.Compare(have, stdlibWant(std.Target)) >= 0 {
				rc.Kind, rc.Advisories = "fix", adIDs(std)
				rc.Reason = "fixes the standard library advisories"
				break
			}
			rc.Reason = "raised by the dependency upgrades"
			for _, p := range changed {
				if i := infos[p]; i != nil && i.GoVersion != "" && i.GoVersion == c.New {
					rc.Reason = fmt.Sprintf("%s@%s declares go %s", i.Path, i.Version, i.GoVersion)
					break
				}
			}
		default:
			by := requiredBy(c.Name, c.New)
			if t := targets[c.Name]; t != nil && c.New != "" {
				rc.Kind, rc.Advisories = "fix", adIDs(t)
				switch {
				case t.Note != "":
					rc.Reason = t.Note
				case semver.Compare(c.New, t.Target) > 0:
					rc.Reason = fmt.Sprintf("the fix needs only %s, but %s requires more", t.Target, by)
				}
			} else if c.New == "" {
				rc.Reason = "removed"
			} else if by != "" {
				rc.Reason = "required by " + by
			} else {
				rc.Reason = "raised to satisfy the upgrades above"
			}
		}
		out = append(out, rc)
	}
	return out
}
