package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/exitcode"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/output"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type outputFlags struct {
	format *string
	path   *string
}

func addOutputFlags(fs *flag.FlagSet) outputFlags {
	return outputFlags{format: fs.String("format", "json", "json or xml"), path: fs.String("out", "", "write output to file")}
}
func (f outputFlags) open(stdout io.Writer) (io.Writer, func() error, error) {
	if *f.format != "json" && *f.format != "xml" {
		return nil, nil, fmt.Errorf("format must be json or xml")
	}
	if *f.path == "" {
		return stdout, func() error { return nil }, nil
	}
	file, err := os.Create(*f.path)
	if err != nil {
		return nil, nil, err
	}
	return file, file.Close, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	_ = ctx
	if len(args) == 0 {
		usage(stderr)
		return exitcode.Usage
	}
	command := args[0]
	if command == "help" || command == "--help" || command == "-h" {
		usage(stdout)
		return exitcode.OK
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outputConfig outputFlags
	if command == "version" {
		outputConfig = addOutputFlags(fs)
	}
	if command != "version" && command != "interfaces" && command != "neighbors" && command != "scan" && command != "bench" && command != "service" {
		usage(stderr)
		return exitcode.Usage
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitcode.OK
		}
		usage(stderr)
		return exitcode.Usage
	}
	if command != "version" {
		fmt.Fprintln(stderr, "not implemented yet")
		return exitcode.Unexpected
	}
	if fs.NArg() != 0 {
		usage(stderr)
		return exitcode.Usage
	}
	writer, closeOutput, err := outputConfig.open(stdout)
	if err != nil {
		fmt.Fprintln(stderr, err)
		usage(stderr)
		return exitcode.Usage
	}
	defer closeOutput()
	v := model.VersionReport{Tool: "mnas-go", Version: version.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version()}
	if !hasFlag(args[1:], "format") {
		_, err = fmt.Fprintf(writer, "mnas-go %s (%s/%s, %s)\n", version.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	} else {
		err = output.WriteVersion(writer, *outputConfig.format, v)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitcode.Unexpected
	}
	return exitcode.OK
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: mnas-go <command> [arguments] [flags]\nCommands: version, interfaces, neighbors, scan, bench, service, help")
}
