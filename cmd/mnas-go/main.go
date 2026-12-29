package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/app"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/exitcode"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/output"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/version"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/winsvc"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type outputFlags struct{ format, path *string }

func addOutputFlags(fs *flag.FlagSet) outputFlags {
	f := fs.String("format", "json", "json or xml")
	p := fs.String("out", "", "write output to file")
	return outputFlags{f, p}
}
func (f outputFlags) open(w io.Writer) (io.Writer, func() error, error) {
	if *f.format != "json" && *f.format != "xml" {
		return nil, nil, fmt.Errorf("format must be json or xml")
	}
	if *f.path == "" {
		return w, func() error { return nil }, nil
	}
	dir := filepath.Dir(*f.path)
	x, e := os.CreateTemp(dir, ".mnas-go-*.tmp")
	if e != nil {
		return nil, nil, e
	}
	tracked := &checkedWriter{file: x}
	done := false
	finish := func() error {
		if done {
			return nil
		}
		done = true
		closeErr := x.Close()
		if tracked.err != nil || !tracked.written {
			_ = os.Remove(x.Name())
			return tracked.err
		}
		if closeErr != nil {
			_ = os.Remove(x.Name())
			return closeErr
		}
		if err := os.Rename(x.Name(), *f.path); err != nil {
			_ = os.Remove(x.Name())
			return err
		}
		return nil
	}
	return tracked, finish, nil
}

type checkedWriter struct {
	file    *os.File
	err     error
	written bool
}

func (w *checkedWriter) Write(p []byte) (int, error) {
	n, e := w.file.Write(p)
	if n > 0 {
		w.written = true
	}
	if e != nil {
		w.err = e
	}
	return n, e
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr, "mnas-go <command> [arguments] [flags]")
		return exitcode.Usage
	}
	cmd := args[0]
	if cmd == "service" {
		return winsvc.Run(ctx, args[1:], stdout, stderr, run)
	}
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		usage(stdout, "mnas-go <command> [arguments] [flags]")
		return 0
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if cmd != "version" && cmd != "interfaces" && cmd != "neighbors" && cmd != "scan" && cmd != "bench" && cmd != "service" {
		usage(stderr, "mnas-go <command> [arguments] [flags]")
		return 2
	}
	var out outputFlags
	if cmd == "version" || cmd == "interfaces" || cmd == "neighbors" || cmd == "scan" || cmd == "bench" {
		out = addOutputFlags(fs)
	}
	var iface *string
	var ouiNeighbor *string
	var redact *bool
	var targetsFile, exclude, methods, ports, oui *string
	var rate, concurrency, retries *int
	var timeout, tcpTimeout *string
	var threshold *float64
	var refusalMin *int
	var all, allowLoopback *bool
	var benchKind string
	var bConcurrency, bRates, bPorts, bMethods, bTimeout, bCooldown *string
	var bRepeat *int
	var bEvents *bool
	if cmd == "bench" {
		bConcurrency = fs.String("concurrency", "8,16,32,64,128", "ARP concurrency levels")
		bRepeat = fs.Int("repeat", 1, "ARP repeat count")
		bRates = fs.String("rates", "100,200,500", "probes per second")
		bPorts = fs.String("ports", "22,80,443,445,3389", "TCP ports")
		bMethods = fs.String("methods", "icmp,tcp", "probe methods")
		bTimeout = fs.String("timeout", "1s", "probe timeout")
		tcpTimeout = fs.String("tcp-timeout", "", "TCP connect timeout (default: automatic)")
		bCooldown = fs.String("cooldown", "10s", "pause between runs")
		bEvents = fs.Bool("events", true, "collect Defender events")
		redact = fs.Bool("redact", false, "redact identifying values")
		allowLoopback = fs.Bool("dev-allow-loopback", false, "allow loopback targets")
	}
	if cmd == "neighbors" || cmd == "interfaces" {
		if cmd == "neighbors" {
			iface = fs.String("interface", "", "interface name or index")
			ouiNeighbor = fs.String("oui-file", "", "IEEE OUI CSV file")
		}
		redact = fs.Bool("redact", false, "redact identifying values")
	}
	if cmd == "scan" {
		targetsFile = fs.String("targets-file", "", "read additional targets from file")
		exclude = fs.String("exclude", "", "addresses or ranges to exclude")
		methods = fs.String("methods", "arp,icmp,tcp,dns", "probe methods")
		ports = fs.String("ports", "22,23,53,80,135,139,443,445,3389,8080,8443,9100", "TCP ports")
		rate = fs.Int("rate", 100, "maximum probes per second")
		concurrency = fs.Int("concurrency", 64, "maximum concurrent hosts")
		timeout = fs.String("timeout", "1000ms", "per-probe timeout")
		tcpTimeout = fs.String("tcp-timeout", "", "TCP connect timeout (default: automatic)")
		retries = fs.Int("retries", 1, "extra ICMP and ARP attempts")
		oui = fs.String("oui-file", "", "IEEE OUI CSV file")
		threshold = fs.Float64("refusal-threshold", .8, "routed refusal suspicion threshold")
		refusalMin = fs.Int("refusal-min", 8, "minimum refusal-only hosts for routed refusal suspicion")
		all = fs.Bool("all", false, "include unanswered addresses")
		redact = fs.Bool("redact", false, "redact identifying values")
		allowLoopback = fs.Bool("dev-allow-loopback", false, "allow loopback targets for local development")
	}
	parseArgs := args[1:]
	if cmd == "scan" {
		parseArgs = moveScanFlags(parseArgs)
	} else if cmd == "bench" {
		if len(parseArgs) > 0 {
			benchKind = parseArgs[0]
			parseArgs = parseArgs[1:]
		}
		parseArgs = moveBenchFlags(parseArgs)
	}
	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout, commandUsage(cmd))
			return 0
		}
		fmt.Fprintln(stderr, err)
		usage(stderr, commandUsage(cmd))
		return 2
	}
	if fs.NArg() != 0 && cmd != "scan" && cmd != "bench" {
		fmt.Fprintln(stderr, "unexpected arguments")
		usage(stderr, commandUsage(cmd))
		return 2
	}
	if cmd == "scan" && fs.NArg() == 0 && *targetsFile == "" {
		fmt.Fprintln(stderr, "scan requires targets")
		usage(stderr, commandUsage(cmd))
		return 2
	}
	if cmd == "version" {
		w, c, e := out.open(stdout)
		if e != nil {
			fmt.Fprintln(stderr, e)
			usage(stderr, commandUsage(cmd))
			return 2
		}
		v := model.VersionReport{Tool: "mnas-go", Version: version.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version()}
		if !wasSet(fs, "format") {
			_, e = fmt.Fprintf(w, "mnas-go %s (%s/%s, %s)\n", version.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		} else {
			e = output.WriteVersion(w, *out.format, v)
		}
		if e == nil {
			e = c()
		}
		if e != nil {
			fmt.Fprintln(stderr, e)
			return 1
		}
		return 0
	}
	w, closeOut, e := out.open(stdout)
	if e != nil {
		fmt.Fprintln(stderr, e)
		if *out.format != "json" && *out.format != "xml" {
			usage(stderr, commandUsage(cmd))
			return 2
		}
		return 1
	}
	defer func() { _ = closeOut() }()
	var doc any
	switch cmd {
	case "interfaces":
		doc, e = app.Interfaces(ctx)
	case "neighbors":
		doc, e = app.Neighbors(ctx, *iface, *ouiNeighbor)
	case "scan":
		doc, e = app.Scan(ctx, app.ScanOptions{Targets: fs.Args(), TargetsFile: *targetsFile, Exclude: *exclude, Methods: *methods, Ports: *ports, Rate: *rate, Concurrency: *concurrency, Timeout: *timeout, TCPTimeout: *tcpTimeout, Retries: *retries, OUIFile: *oui, RefusalThreshold: *threshold, RefusalMin: *refusalMin, All: *all, Redact: *redact, AllowLoopback: *allowLoopback})
	case "bench":
		if benchKind != "arp" && benchKind != "rate" {
			fmt.Fprintln(stderr, "bench requires arp or rate")
			return 2
		}
		if len(fs.Args()) == 0 {
			fmt.Fprintln(stderr, "bench requires targets")
			return 2
		}
		if benchKind == "arp" && !wasSet(fs, "cooldown") {
			*bCooldown = "5s"
		}
		doc, e = app.Bench(ctx, app.BenchOptions{Kind: benchKind, Targets: fs.Args(), Concurrency: *bConcurrency, Repeat: *bRepeat, Rates: *bRates, Ports: *bPorts, Methods: *bMethods, Timeout: *bTimeout, TCPTimeout: *tcpTimeout, Cooldown: *bCooldown, Events: *bEvents, Redact: *redact, AllowLoopback: *allowLoopback})
	default:
		fmt.Fprintln(stderr, "not implemented yet")
		return 1
	}
	if e != nil {
		var usageErr app.UsageError
		if errors.As(e, &usageErr) {
			fmt.Fprintln(stderr, e)
			usage(stderr, commandUsage(cmd))
			return 2
		}
		fmt.Fprintln(stderr, e)
		return 1
	}
	if redact != nil && *redact {
		doc, e = output.Redact(doc)
		if e != nil {
			fmt.Fprintln(stderr, e)
			return 1
		}
	}
	if e = output.Write(w, *out.format, doc); e != nil {
		fmt.Fprintln(stderr, e)
		return 1
	}
	if e = closeOut(); e != nil {
		fmt.Fprintln(stderr, e)
		return 1
	}
	closeOut = func() error { return nil }
	if ctx.Err() != nil {
		return 1
	}
	return 0
}
func moveScanFlags(args []string) []string {
	bools := map[string]bool{"all": true, "redact": true, "dev-allow-loopback": true}
	known := map[string]bool{"format": true, "out": true, "targets-file": true, "exclude": true, "methods": true, "ports": true, "rate": true, "concurrency": true, "timeout": true, "tcp-timeout": true, "retries": true, "oui-file": true, "refusal-threshold": true, "refusal-min": true, "all": true, "redact": true, "dev-allow-loopback": true}
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		name, _, _ = strings.Cut(name, "=")
		if !known[name] {
			positional = append(positional, a)
			continue
		}
		flags = append(flags, a)
		if !strings.Contains(a, "=") && !bools[name] && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, positional...)
}
func wasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
func usage(w io.Writer, s string) { fmt.Fprintln(w, "Usage: "+s) }
func commandUsage(c string) string {
	switch c {
	case "version":
		return "mnas-go version [--format json|xml] [--out path]"
	case "interfaces":
		return "mnas-go interfaces [--format json|xml] [--out path] [--redact]"
	case "neighbors":
		return "mnas-go neighbors [--interface name|index] [--oui-file path] [--format json|xml] [--out path] [--redact]"
	case "scan":
		return "mnas-go scan <targets...> [--targets-file path] [--exclude targets] [--methods list] [--ports list] [--rate n] [--concurrency n] [--timeout duration] [--tcp-timeout duration] [--retries n] [--oui-file path] [--refusal-threshold n] [--refusal-min n] [--all] [--redact] [--format json|xml] [--out path]"
	case "bench":
		return "mnas-go bench <arp <cidr>|rate <targets...>> [--concurrency list] [--repeat n] [--rates list] [--ports list] [--methods list] [--timeout duration] [--tcp-timeout duration] [--cooldown duration] [--events] [--redact] [--format json|xml] [--out path]"
	default:
		return "mnas-go <command> [arguments] [flags]"
	}
}
func moveBenchFlags(args []string) []string {
	bools := map[string]bool{"events": true, "redact": true, "dev-allow-loopback": true}
	known := map[string]bool{"format": true, "out": true, "concurrency": true, "repeat": true, "rates": true, "ports": true, "methods": true, "timeout": true, "tcp-timeout": true, "cooldown": true, "events": true, "redact": true, "dev-allow-loopback": true}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		name, _, _ = strings.Cut(name, "=")
		if !known[name] {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		if !strings.Contains(a, "=") && !bools[name] && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, pos...)
}
