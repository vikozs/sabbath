// Command sabbath puts a cluster into a scheduled read-only window (a change
// freeze) for human-initiated changes, and lifts it safely.
//
// Enforcement is a ValidatingAdmissionPolicy (API-server-native, no webhook in
// the mutating path). A small controller (this same binary, `reconcile --loop`)
// is the clock: it computes whether the freeze is active and writes that to a
// ConfigMap the policy reads. Reads are never gated; only mutations by
// non-exempt human subjects on gated resources are blocked while frozen.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // Windows has no system timezone database

	"github.com/vikozs/sabbath/internal/clock"
	"github.com/vikozs/sabbath/internal/cluster"
	"github.com/vikozs/sabbath/internal/config"
	"github.com/vikozs/sabbath/internal/policy"
	"github.com/vikozs/sabbath/internal/render"
	"github.com/vikozs/sabbath/internal/schedule"
	"github.com/vikozs/sabbath/internal/webhook"
)

var version = "0.1.0-dev"

const usage = `sabbath - a scheduled read-only window (change freeze) for your cluster.

USAGE
  sabbath render     [flags]              Print the manifests (no cluster needed)
  sabbath install    [flags]              Render and apply them
  sabbath uninstall  [--delete-namespace] [flags]
                                          Remove all sabbath objects (either backend)
  sabbath status     [--cluster] [flags]  Is the freeze active now?
  sabbath windows    [flags]              Show the schedule and next transitions
  sabbath simulate   [flags]              What would be blocked, for whom, when
  sabbath lift       --reason <id> [--until HH:MM]   Break-glass: end the freeze now
  sabbath resume     [flags]              Cancel a break-glass lift; schedule resumes
  sabbath reconcile  [--loop] [flags]     The clock: compute state, patch the param
  sabbath webhook    --serve [flags]      Run the webhook backend (for k8s < 1.30)
  sabbath version

COMMON FLAGS
  --config <file>          JSON config file (overlays the defaults)
  --timezone <IANA>        e.g. Europe/Ljubljana
  --window name:sd:HH:MM:ed:HH:MM  Repeatable; replaces default windows (e.g. weekend:fri:16:00:mon:06:00)
  --mode off|warn|enforce  warn (default) reports without blocking; enforce blocks
  --backend vap|webhook    vap (default, k8s 1.30+) or webhook (older clusters)
  --namespace <ns>         Where the param + clock live (default sabbath-system)
  --breakglass-group <g>   Group that always bypasses the freeze
  --gate-serviceaccount <u>  Repeatable; freeze this SA too (e.g. the CD controller)
  --image <ref>            Controller image for the clock Deployment

sabbath never blocks reads. It blocks mutating changes by non-exempt human
subjects to gated resources while a freeze window is active. All service accounts,
nodes and control-plane components are exempt by default, so controllers keep
running.
`

// releaseVersion matches the version goreleaser stamps into a build.
var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func init() {
	// A released CLI installs the controller it was released with, not whatever
	// "latest" points to when a pod restarts.
	if releaseVersion.MatchString(version) && !strings.Contains(version, "-dev") && !strings.Contains(version, "SNAPSHOT") {
		config.DefaultImage = "ghcr.io/vikozs/sabbath:" + version
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "render":
		os.Exit(cmdRender(args))
	case "install":
		os.Exit(cmdInstall(args))
	case "uninstall":
		os.Exit(cmdUninstall(args))
	case "status":
		os.Exit(cmdStatus(args))
	case "windows":
		os.Exit(cmdWindows(args))
	case "simulate":
		os.Exit(cmdSimulate(args))
	case "lift":
		os.Exit(cmdLift(args))
	case "resume":
		os.Exit(cmdResume(args))
	case "reconcile":
		os.Exit(cmdReconcile(args))
	case "webhook":
		os.Exit(cmdWebhook(args))
	case "version", "--version", "-v":
		fmt.Println("sabbath " + version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

// repeatable string flag.
type strs []string

func (s *strs) String() string { return strings.Join(*s, ",") }
func (s *strs) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// commonFlags registers the shared config knobs and returns a resolver.
type common struct {
	fs        *flag.FlagSet
	configF   *string
	tz        *string
	windows   strs
	mode      *string
	namespace *string
	bgGroup   *string
	gatedSA   strs
	image     *string
	backend   *string
}

func newCommon(name string) *common {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	c := &common{
		fs:        fs,
		configF:   fs.String("config", "", "JSON config file"),
		tz:        fs.String("timezone", "", "IANA timezone override"),
		mode:      fs.String("mode", "", "off|warn|enforce override"),
		namespace: fs.String("namespace", "", "namespace override"),
		bgGroup:   fs.String("breakglass-group", "", "extra break-glass group"),
		image:     fs.String("image", "", "controller image override"),
		backend:   fs.String("backend", "", "vap|webhook (enforcement backend)"),
	}
	fs.Var(&c.windows, "window", "name:startDay:startTime:endDay:endTime (repeatable)")
	fs.Var(&c.gatedSA, "gate-serviceaccount", "service account to freeze too (repeatable)")
	return c
}

func (c *common) resolve() (config.Config, error) {
	cfg, err := config.Load(*c.configF)
	if err != nil {
		return cfg, err
	}
	if *c.tz != "" {
		cfg.Timezone = *c.tz
	}
	if *c.mode != "" {
		cfg.Mode = *c.mode
	}
	if *c.namespace != "" {
		cfg.Namespace = *c.namespace
	}
	if *c.image != "" {
		cfg.Image = *c.image
	}
	if *c.backend != "" {
		cfg.Backend = *c.backend
	}
	if *c.bgGroup != "" {
		cfg.ExemptGroups = append(cfg.ExemptGroups, *c.bgGroup)
	}
	cfg.GatedServiceAccounts = append(cfg.GatedServiceAccounts, c.gatedSA...)
	if len(c.windows) > 0 {
		ws, err := parseWindows(c.windows)
		if err != nil {
			return cfg, err
		}
		cfg.Windows = ws
	}
	return cfg, cfg.Validate()
}

func parseWindows(specs []string) ([]config.WindowSpec, error) {
	var out []config.WindowSpec
	for _, s := range specs {
		p := strings.Split(s, ":")
		// The times have a colon themselves, so a spec splits into 7 parts.
		if len(p) == 7 {
			out = append(out, config.WindowSpec{
				Name: p[0], StartDay: p[1], StartTime: p[2] + ":" + p[3],
				EndDay: p[4], EndTime: p[5] + ":" + p[6],
			})
			continue
		}
		return nil, fmt.Errorf("bad --window %q (want name:sday:HH:MM:eday:HH:MM)", s)
	}
	return out, nil
}

func cmdRender(args []string) int {
	c := newCommon("render")
	_ = c.fs.Parse(args)
	cfg, err := c.resolve()
	if err != nil {
		return fail(err)
	}
	fmt.Print(render.All(cfg))
	return 0
}

func cmdInstall(args []string) int {
	c := newCommon("install")
	dryRun := c.fs.Bool("dry-run", false, "print what would be applied, do not apply")
	_ = c.fs.Parse(args)
	cfg, err := c.resolve()
	if err != nil {
		return fail(err)
	}
	stale := render.Stale(cfg)
	if *dryRun {
		fmt.Print(render.All(cfg))
		fmt.Fprintln(os.Stderr, "[dry-run] an existing param keeps its live value; these would be removed if present:")
		for _, o := range stale {
			fmt.Fprintf(os.Stderr, "[dry-run]   %s: %s\n", o.Type, strings.Join(o.Names, ", "))
		}
		return 0
	}
	ctx := context.Background()
	param, err := cluster.GetParam(ctx, cfg.Namespace, cfg.ParamName)
	if err != nil {
		return fail(err)
	}
	// The param belongs to the clock once it exists. Applying it again would
	// reset active to "false" and open the cluster in the middle of a freeze.
	manifests := render.All(cfg)
	if param != nil {
		manifests = render.Update(cfg)
	}
	out, err := cluster.Apply(ctx, manifests)
	fmt.Print(out)
	if err != nil {
		return fail(err)
	}
	if err := deleteAll(ctx, stale); err != nil {
		return fail(fmt.Errorf("applied, but objects of an earlier mode or backend are still there: %w", err))
	}
	state := "It is inactive now; the clock will freeze on schedule."
	if param != nil {
		state = "The current freeze state was kept."
	}
	fmt.Printf("sabbath installed in %s, mode=%s. %s\n", cfg.Namespace, cfg.Mode, state)
	if cfg.Mode == "enforce" {
		fmt.Println("mode is ENFORCE: gated human changes will be denied during windows. Run a few weeks in --mode warn first if unsure.")
	}
	return 0
}

// deleteAll deletes every object it can and reports all failures.
func deleteAll(ctx context.Context, objects []render.Object) error {
	var errs []error
	for _, o := range objects {
		out, err := cluster.DeleteObjects(ctx, o.Type, o.Namespace, o.Names)
		fmt.Print(out)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func cmdUninstall(args []string) int {
	c := newCommon("uninstall")
	deleteNS := c.fs.Bool("delete-namespace", false, "also delete the namespace, with everything else in it")
	_ = c.fs.Parse(args)
	cfg, err := c.resolve()
	if err != nil {
		return fail(err)
	}
	objects := render.Owned(cfg)
	if *deleteNS {
		objects = append(objects, render.Object{Type: "namespaces", Names: []string{cfg.Namespace}})
	}
	if err := deleteAll(context.Background(), objects); err != nil {
		return fail(err)
	}
	fmt.Println("sabbath removed.")
	if !*deleteNS {
		fmt.Printf("Namespace %s was kept (it may hold other things). Remove it with --delete-namespace.\n", cfg.Namespace)
	}
	return 0
}

func cmdStatus(args []string) int {
	c := newCommon("status")
	fromCluster := c.fs.Bool("cluster", false, "read the live param instead of computing locally")
	_ = c.fs.Parse(args)
	cfg, err := c.resolve()
	if err != nil {
		return fail(err)
	}
	if *fromCluster {
		param, err := readParam(context.Background(), nil, cfg.Namespace, cfg.ParamName)
		if err != nil {
			return fail(err)
		}
		data := param.Data
		fmt.Printf("cluster param %s/%s: active=%q reason=%q until=%q\n",
			cfg.Namespace, cfg.ParamName, data["active"], data["reason"], data["until"])
		return 0
	}
	sch, err := cfg.Schedule()
	if err != nil {
		return fail(err)
	}
	st := sch.At(time.Now())
	if st.Active {
		fmt.Printf("FROZEN (%s). Lifts %s (%s). Mode: %s.\n",
			st.Reason, st.Until.Format("Mon 2006-01-02 15:04 MST"), cfg.Timezone, cfg.Mode)
	} else {
		nxt := sch.NextEdges(time.Now(), 1)
		when := "no upcoming window"
		if len(nxt) > 0 {
			when = "next freeze " + nxt[0].At.Format("Mon 2006-01-02 15:04 MST")
		}
		fmt.Printf("open (not frozen). %s. Mode: %s.\n", when, cfg.Mode)
	}
	return 0
}

func cmdWindows(args []string) int {
	c := newCommon("windows")
	_ = c.fs.Parse(args)
	cfg, err := c.resolve()
	if err != nil {
		return fail(err)
	}
	sch, err := cfg.Schedule()
	if err != nil {
		return fail(err)
	}
	fmt.Printf("timezone: %s   mode: %s\n\n", cfg.Timezone, cfg.Mode)
	for _, l := range sch.Describe() {
		fmt.Println("  " + l)
	}
	fmt.Println("\nnext transitions:")
	for _, e := range sch.NextEdges(time.Now(), 6) {
		dir := "OFF -> open"
		if e.Into {
			dir = "ON  -> frozen"
		}
		fmt.Printf("  %s   %s  (%s)\n", e.At.Format("Mon 2006-01-02 15:04 MST"), dir, e.What)
	}
	return 0
}

func cmdSimulate(args []string) int {
	c := newCommon("simulate")
	at := c.fs.String("at", "", `when, e.g. "Fri 18:00", "2026-08-14 18:00", or RFC3339 (default: now)`)
	user := c.fs.String("user", "alice", "request username")
	groups := c.fs.String("groups", "developers", "comma-separated groups")
	op := c.fs.String("op", "UPDATE", "CREATE|UPDATE|DELETE")
	group := c.fs.String("group", "apps", "resource apiGroup (\"\" for core)")
	resource := c.fs.String("resource", "deployments", "resource (plural)")
	sub := c.fs.String("subresource", "", "subresource, e.g. status")
	ns := c.fs.String("ns", "default", "namespace")
	_ = c.fs.Parse(args)
	cfg, err := c.resolve()
	if err != nil {
		return fail(err)
	}
	sch, err := cfg.Schedule()
	if err != nil {
		return fail(err)
	}
	when := time.Now()
	if *at != "" {
		when, err = parseAt(*at, sch.Location)
		if err != nil {
			return fail(err)
		}
	}
	st := sch.At(when)
	req := policy.Request{
		Operation: *op, Username: *user, Groups: splitCSV(*groups),
		Group: *group, Resource: *resource, Subresource: *sub, Namespace: *ns,
	}
	d := policy.Decide(cfg.PolicyConfig(), st.Active, req)
	fmt.Printf("at %s  (%s)\n", when.In(sch.Location).Format("Mon 2006-01-02 15:04 MST"), cfg.Timezone)
	fmt.Printf("freeze: %s\n", ternary(st.Active, "ACTIVE ("+st.Reason+")", "not active"))
	fmt.Printf("request: %s %s %s%s by %s %v in ns/%s\n", req.Operation, groupResource(req), sub2(req), "", req.Username, req.Groups, req.Namespace)
	verdict := "ALLOWED"
	if d.Blocked {
		verdict = "BLOCKED"
	}
	fmt.Printf("verdict: %s (%s)\n", verdict, d.Reason)
	if d.Blocked && req.Resource != "namespaces" {
		fmt.Println("note: a namespace labelled sabbath.io/exempt=true is exempt; that cannot be checked without a cluster.")
	}
	if d.Blocked && cfg.Mode != "enforce" {
		fmt.Printf("note: mode is %q, so in reality this would be %s, not denied.\n",
			cfg.Mode, ternary(cfg.Mode == "warn", "warned + audited", "ignored"))
	}
	return 0
}

// paramFlags registers the flags that say where the param is, and returns a
// function that resolves them after parsing.
func paramFlags(fs *flag.FlagSet) func() (config.Config, error) {
	cfgFile := fs.String("config", "", "JSON config file")
	ns := fs.String("namespace", "", "param namespace override")
	name := fs.String("param-name", "", "param name override")
	return func() (config.Config, error) {
		cfg, err := config.Load(*cfgFile)
		if err != nil {
			return cfg, err
		}
		if *ns != "" {
			cfg.Namespace = *ns
		}
		if *name != "" {
			cfg.ParamName = *name
		}
		return cfg, nil
	}
}

// readParam reads the param through the in-cluster API, or kubectl when incl is
// nil. A missing param is an error.
func readParam(ctx context.Context, incl *cluster.InCluster, ns, name string) (*cluster.Param, error) {
	if incl != nil {
		return incl.GetParam(ctx, ns, name)
	}
	p, err := cluster.GetParam(ctx, ns, name)
	if err == nil && p == nil {
		err = fmt.Errorf("configmap %s/%s not found (is sabbath installed there?)", ns, name)
	}
	return p, err
}

func cmdLift(args []string) int {
	fs := flag.NewFlagSet("lift", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	reason := fs.String("reason", "", "why (e.g. an incident id) - required")
	until := fs.String("until", "", "auto-resume at HH:MM today/tomorrow (default +2h)")
	target := paramFlags(fs)
	tz := fs.String("timezone", "", "timezone for --until (default: the one of the installation)")
	_ = fs.Parse(args)
	if *reason == "" {
		return fail(fmt.Errorf("--reason is required (name the incident/change)"))
	}
	cfg, err := target()
	if err != nil {
		return fail(err)
	}
	ctx := context.Background()
	if *tz == "" {
		param, err := readParam(ctx, nil, cfg.Namespace, cfg.ParamName)
		if err != nil {
			return fail(err)
		}
		*tz = param.Data["timezone"]
	}
	if *tz == "" { // a param written by an older version
		*tz = cfg.Timezone
	}
	loc, err := time.LoadLocation(*tz)
	if err != nil {
		return fail(err)
	}
	overrideUntil := time.Now().In(loc).Add(2 * time.Hour)
	if *until != "" {
		overrideUntil, err = parseAt(*until, loc)
		if err != nil {
			return fail(err)
		}
		if !overrideUntil.After(time.Now()) {
			return fail(fmt.Errorf("--until %s is in the past", overrideUntil.In(loc).Format("Mon 2006-01-02 15:04 MST")))
		}
	}
	data := map[string]string{
		"active":        "false",
		"override":      "off",
		"overrideUntil": overrideUntil.UTC().Format(time.RFC3339),
		"reason":        "break-glass: " + *reason,
		"until":         overrideUntil.In(loc).Format("2006-01-02 15:04 MST"),
	}
	out, err := cluster.PatchParam(ctx, cfg.Namespace, cfg.ParamName, data, "")
	fmt.Print(out)
	if err != nil {
		return fail(err)
	}
	fmt.Printf("freeze lifted until %s (reason: %s). The clock will not re-freeze before then. Run `sabbath resume` to end early.\n",
		overrideUntil.In(loc).Format("Mon 15:04 MST"), *reason)
	return 0
}

func cmdResume(args []string) int {
	fs := flag.NewFlagSet("resume", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	target := paramFlags(fs)
	_ = fs.Parse(args)
	cfg, err := target()
	if err != nil {
		return fail(err)
	}
	// Clear the override; the next reconcile sets active purely from schedule.
	data := map[string]string{"override": "", "overrideUntil": ""}
	out, err := cluster.PatchParam(context.Background(), cfg.Namespace, cfg.ParamName, data, "")
	fmt.Print(out)
	if err != nil {
		return fail(err)
	}
	fmt.Println("break-glass override cleared; the schedule now governs the freeze again.")
	return 0
}

func cmdWebhook(args []string) int {
	fs := flag.NewFlagSet("webhook", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	serve := fs.Bool("serve", false, "run the validating-webhook server")
	addr := fs.String("addr", ":8443", "listen address")
	certFile := fs.String("tls-cert", "", "TLS certificate file (HTTPS if set)")
	keyFile := fs.String("tls-key", "", "TLS key file")
	cfgFile := fs.String("config", "", "JSON config file (exemptions, gated resources, mode)")
	inCluster := fs.Bool("in-cluster", false, "read the freeze flag via the in-cluster API")
	interval := fs.Duration("interval", 10*time.Second, "how often to refresh the freeze flag")
	ns := fs.String("param-namespace", "sabbath-system", "param namespace")
	name := fs.String("param-name", "sabbath-freeze", "param name")
	_ = fs.Parse(args)
	if !*serve {
		return fail(fmt.Errorf("use: sabbath webhook --serve [--tls-cert ... --tls-key ...]"))
	}
	if (*certFile == "") != (*keyFile == "") {
		return fail(fmt.Errorf("--tls-cert and --tls-key belong together; without TLS, give neither"))
	}
	cfg, err := config.Load(*cfgFile)
	if err != nil {
		return fail(err)
	}

	// Freeze-flag source: in-cluster API poll, or kubectl poll, or (no source) off.
	var incl *cluster.InCluster
	if *inCluster {
		incl, err = cluster.NewInCluster()
		if err != nil {
			return fail(err)
		}
	}
	fetch := func() (bool, error) {
		param, err := readParam(context.Background(), incl, *ns, *name)
		if err != nil {
			return false, err
		}
		return param.Data["active"] == "true", nil
	}
	poller := webhook.NewPoller(*interval, fetch)
	go poller.Start(context.Background())

	h := &webhook.Handler{Cfg: cfg.PolicyConfig(), Mode: cfg.Mode, State: poller}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Printf("sabbath webhook listening on %s (mode=%s, tls=%v)\n", *addr, cfg.Mode, *certFile != "")
	if *certFile != "" {
		certs, cerr := webhook.NewCertReloader(*certFile, *keyFile)
		if cerr != nil {
			return fail(cerr)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate}
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	return fail(err)
}

func cmdReconcile(args []string) int {
	fs := flag.NewFlagSet("reconcile", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	loop := fs.Bool("loop", false, "run continuously")
	interval := fs.Duration("interval", 30*time.Second, "loop interval")
	inCluster := fs.Bool("in-cluster", false, "patch via the in-cluster API instead of kubectl")
	dryRun := fs.Bool("dry-run", false, "print desired state, do not write")
	ns := fs.String("param-namespace", "sabbath-system", "param namespace")
	name := fs.String("param-name", "sabbath-freeze", "param name")
	tz := fs.String("timezone", "Europe/Ljubljana", "timezone")
	var windows strs
	fs.Var(&windows, "window", "name:sday:HH:MM:eday:HH:MM (repeatable)")
	_ = fs.Parse(args)

	specs := windows
	if len(specs) == 0 {
		specs = strs{"weekend:fri:16:00:mon:06:00"}
	}
	wspecs, err := parseWindows(specs)
	if err != nil {
		return fail(err)
	}
	var ws []schedule.Window
	for _, w := range wspecs {
		win, err := schedule.NewWindow(w.Name, w.StartDay, w.StartTime, w.EndDay, w.EndTime)
		if err != nil {
			return fail(err)
		}
		ws = append(ws, win)
	}
	sch, err := schedule.Load(*tz, ws, nil)
	if err != nil {
		return fail(err)
	}

	var incl *cluster.InCluster
	if *inCluster {
		incl, err = cluster.NewInCluster()
		if err != nil {
			return fail(err)
		}
	}

	read := func(ctx context.Context) (*cluster.Param, error) {
		return readParam(ctx, incl, *ns, *name)
	}
	write := func(ctx context.Context, data map[string]string, rv string) error {
		if incl != nil {
			return incl.PatchConfigMapData(ctx, *ns, *name, data, rv)
		}
		_, err := cluster.PatchParam(ctx, *ns, *name, data, rv)
		return err
	}
	once := func() error {
		ctx := context.Background()
		if !*dryRun {
			return reconcile(ctx, sch, time.Now(), read, write)
		}
		var current map[string]string
		if param, err := read(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "[dry-run] cannot read the param, showing the schedule only (a lift would not be seen): %v\n", err)
		} else {
			current = param.Data
		}
		now := time.Now()
		data := clock.Desired(sch, now, current)
		fmt.Printf("[dry-run] %s -> active=%s reason=%q until=%q\n",
			now.In(sch.Location).Format("15:04:05"), data["active"], data["reason"], data["until"])
		return nil
	}

	if !*loop {
		if err := once(); err != nil {
			return fail(err)
		}
		return 0
	}
	for {
		if err := once(); err != nil {
			fmt.Fprintln(os.Stderr, "reconcile error: "+err.Error())
		}
		time.Sleep(*interval)
	}
}

// reconcile writes the desired state once. It writes nothing unless it has read
// the param first: without it a break-glass lift is invisible, and the schedule
// would overwrite it. The write is conditional on what was read, for the same
// reason, so a lift that lands in between is read again instead of lost.
func reconcile(ctx context.Context, sch *schedule.Schedule, now time.Time,
	read func(context.Context) (*cluster.Param, error),
	write func(context.Context, map[string]string, string) error) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		var param *cluster.Param
		param, err = read(ctx)
		if err != nil {
			return fmt.Errorf("param not read, nothing written: %w", err)
		}
		err = write(ctx, clock.Desired(sch, now, param.Data), param.ResourceVersion)
		if !cluster.IsConflict(err) {
			return err
		}
	}
	return err
}

// ---------- helpers ----------

func parseAt(s string, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04", s, loc); err == nil {
		return t, nil
	}
	// "Fri 18:00" -> next occurrence of that weekday+time from now.
	parts := strings.Fields(s)
	if len(parts) == 2 {
		days := map[string]time.Weekday{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
		if wd, ok := days[strings.ToLower(parts[0])]; ok {
			if hm, err := time.Parse("15:04", parts[1]); err == nil {
				now := time.Now().In(loc)
				for i := 0; i < 8; i++ {
					day := time.Date(now.Year(), now.Month(), now.Day()+i, hm.Hour(), hm.Minute(), 0, 0, loc)
					if day.Weekday() == wd && day.After(now) {
						return day, nil
					}
				}
			}
		}
	}
	// "HH:MM" today (used by --until).
	if hm, err := time.Parse("15:04", s); err == nil {
		now := time.Now().In(loc)
		t := time.Date(now.Year(), now.Month(), now.Day(), hm.Hour(), hm.Minute(), 0, 0, loc)
		if !t.After(now) {
			t = time.Date(now.Year(), now.Month(), now.Day()+1, hm.Hour(), hm.Minute(), 0, 0, loc)
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf("could not parse time %q (try \"18:00\", \"Fri 18:00\", \"2006-01-02 15:04\", or RFC3339; 24-hour clock)", s)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func groupResource(r policy.Request) string {
	if r.Group == "" {
		return r.Resource
	}
	return r.Resource + "." + r.Group
}
func sub2(r policy.Request) string {
	if r.Subresource == "" {
		return ""
	}
	return "/" + r.Subresource + " "
}

func ternary(b bool, a, c string) string {
	if b {
		return a
	}
	return c
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "error: "+err.Error())
	return 1
}
