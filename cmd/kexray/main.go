// Command kexray passively observes TLS handshakes and reports which
// connections negotiate post-quantum key exchange.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/capture"
	"github.com/sudharsanomprakash/kexray/internal/cbom"
	"github.com/sudharsanomprakash/kexray/internal/demo"
	"github.com/sudharsanomprakash/kexray/internal/flow"
	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/k8s"
	"github.com/sudharsanomprakash/kexray/internal/netparse"
	"github.com/sudharsanomprakash/kexray/internal/policy"
	"github.com/sudharsanomprakash/kexray/internal/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func init() {
	// "go install ...@v0.2.0" sets no ldflags; take the module version.
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = bi.Main.Version
		}
	}
}

const usage = `kexray - passive post-quantum TLS observability

Usage:
  kexray capture [flags]          capture live traffic (Linux, CAP_NET_RAW) and serve reports
  kexray analyze [flags] FILE     analyze a pcap file ("-" for stdin)
  kexray demo [flags]             generate a demo inventory from real TLS stacks and serve it
  kexray version

Run "kexray <command> -h" for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "capture":
		err = runCapture(os.Args[2:])
	case "analyze":
		err = runAnalyze(os.Args[2:])
	case "demo":
		err = runDemo(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("kexray", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kexray:", err)
		os.Exit(1)
	}
}

func logger(verbose bool) *slog.Logger {
	lvl := slog.LevelInfo
	if verbose {
		lvl = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

func runCapture(args []string) error {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	iface := fs.String("interface", "any", "interface to capture on, or \"any\"")
	listen := fs.String("listen", ":9090", "address for the report, API and /metrics")
	k8sMode := fs.String("kubernetes", "auto", "resolve workloads via the Kubernetes API: auto, on, off")
	scope := fs.String("scope", envOr("KEXRAY_SCOPE", envOr("NODE_NAME", "")), "name of what is observed (cluster/node), shown in reports")
	maxFlows := fs.Int("max-flows", 65536, "maximum concurrent handshakes reassembled")
	pcapOut := fs.String("write-pcap", "", "also write captured TCP packets to this pcap file (debugging)")
	verbose := fs.Bool("v", false, "debug logging")
	fs.Parse(args)
	log := logger(*verbose)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var resolver inventory.Resolver = inventory.IPResolver{}
	if *k8sMode != "off" {
		r, err := k8s.InCluster(log)
		switch {
		case err == nil:
			if err := r.Refresh(ctx); err != nil {
				if *k8sMode == "on" {
					return fmt.Errorf("kubernetes: %w", err)
				}
				log.Warn("kubernetes lookup failed; labelling by IP until it recovers", "err", err)
			}
			go r.Run(ctx)
			resolver = r
			log.Info("kubernetes workload resolution enabled")
		case *k8sMode == "on":
			return fmt.Errorf("kubernetes: %w", err)
		default:
			log.Info("not in Kubernetes; labelling endpoints by IP")
		}
	}

	src, err := capture.OpenLive(*iface)
	if err != nil {
		return err
	}
	defer src.Close()

	inv := inventory.New(0)
	p := capture.NewPipeline(inv, resolver, flow.Config{MaxFlows: *maxFlows})
	if *pcapOut != "" {
		f, err := os.Create(*pcapOut)
		if err != nil {
			return err
		}
		defer f.Close()
		w, err := netparse.NewPcapWriter(f)
		if err != nil {
			return err
		}
		p.WritePcap(w)
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           (&server.Server{Inv: inv, Stats: p.Stats, Version: version, Scope: *scope}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Info("serving", "addr", *listen, "report", "/", "cbom", "/cbom.json", "metrics", "/metrics")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "err", err)
			stop()
		}
	}()
	log.Info("capturing", "interface", *iface)
	err = p.Run(ctx, src)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
	return err
}

func runAnalyze(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	cbomOut := fs.String("cbom", "", "write a CycloneDX 1.6 CBOM to this file")
	jsonOut := fs.String("json", "", "write the inventory snapshot as JSON to this file")
	htmlOut := fs.String("html", "", "write the HTML report to this file")
	top := fs.Int("top", 20, "number of connections to print")
	failBelow := fs.Float64("fail-below", -1, "exit with status 3 if PQ readiness (0-1) is below this; for CI gates")
	failOn := fs.String("fail-on", "", "exit with status 3 if any handshake is at or above this Dec 30, 2026 USG joint-statement tier: mitigate-immediately or transition-quickly")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: kexray analyze [flags] FILE.pcap")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	var gate policy.Urgency
	switch *failOn {
	case "":
	case policy.MitigateImmediately.String():
		gate = policy.MitigateImmediately
	case policy.TransitionQuickly.String():
		gate = policy.TransitionQuickly
	default:
		fmt.Fprintf(os.Stderr, "--fail-on must be mitigate-immediately or transition-quickly, not %q\n", *failOn)
		os.Exit(2)
	}
	src, err := capture.OpenPcap(fs.Arg(0))
	if err != nil {
		return err
	}
	defer src.Close()
	inv := inventory.New(0)
	p := capture.NewPipeline(inv, inventory.IPResolver{}, flow.Config{IdleTimeout: time.Hour})
	if err := p.Run(context.Background(), src); err != nil {
		return err
	}
	snap := inv.Snapshot()
	if err := writeOutputs(snap, *cbomOut, *jsonOut, *htmlOut, fs.Arg(0)); err != nil {
		return err
	}
	printSummary(os.Stdout, snap, *top)
	if *failBelow >= 0 && snap.Readiness < *failBelow {
		fmt.Fprintf(os.Stderr, "PQ readiness %.1f%% is below the required %.1f%%\n", 100*snap.Readiness, 100**failBelow)
		os.Exit(3)
	}
	if gate > 0 {
		var n uint64
		for u, c := range snap.ByUSG2026 {
			if u >= gate {
				n += c
			}
		}
		if n > 0 {
			fmt.Fprintf(os.Stderr, "%d handshakes are at or above the %q tier of the Dec 30, 2026 USG joint statement\n", n, gate)
			os.Exit(3)
		}
	}
	return nil
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:9090", "address to serve the demo report on; empty to just print")
	pcapOut := fs.String("write-pcap", "", "write the demo traffic to a pcap file")
	cbomOut := fs.String("cbom", "", "write a CycloneDX 1.6 CBOM to this file")
	htmlOut := fs.String("html", "", "write the HTML report to this file")
	fs.Parse(args)

	inv := inventory.New(0)
	fmt.Fprintln(os.Stderr, "Generating demo traffic with real TLS handshakes (simulated cluster addressing)...")
	p, err := demo.Run(inv, *pcapOut)
	if err != nil {
		return err
	}
	snap := inv.Snapshot()
	if err := writeOutputs(snap, *cbomOut, "", *htmlOut, "demo-cluster"); err != nil {
		return err
	}
	printSummary(os.Stdout, snap, 20)
	if *listen == "" {
		return nil
	}
	h := (&server.Server{Inv: inv, Stats: p.Stats, Version: version, Scope: "demo-cluster"}).Handler()
	fmt.Fprintf(os.Stderr, "\nReport: http://%s/   CBOM: http://%s/cbom.json   Metrics: http://%s/metrics\n", *listen, *listen, *listen)
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

func writeOutputs(snap inventory.Snapshot, cbomPath, jsonPath, htmlPath, scope string) error {
	if cbomPath != "" {
		b, err := cbom.Render(snap, cbom.Options{ToolVersion: version, Scope: scope})
		if err != nil {
			return err
		}
		if err := os.WriteFile(cbomPath, b, 0o644); err != nil {
			return err
		}
	}
	if jsonPath != "" {
		b, err := json.MarshalIndent(snap, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(jsonPath, b, 0o644); err != nil {
			return err
		}
	}
	if htmlPath != "" {
		f, err := os.Create(htmlPath)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := server.WriteReport(f, snap, scope, version); err != nil {
			return err
		}
	}
	return nil
}

func printSummary(w io.Writer, s inventory.Snapshot, top int) {
	fmt.Fprintf(w, "\nHandshakes: %d (server side observed: %d)\n", s.Handshakes, s.Observed)
	fmt.Fprintf(w, "PQ readiness: %.1f%%   Risk score: %d/100\n", 100*s.Readiness, s.RiskScore)
	fmt.Fprint(w, "USG joint statement (Dec 30, 2026):")
	for _, u := range policy.Urgencies {
		if n := s.ByUSG2026[u]; n > 0 {
			fmt.Fprintf(w, "  %s %d", u, n)
		}
	}
	fmt.Fprint(w, "\n\n")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RISK\tVERDICT\tUSG 2026\tCLIENT -> SERVER\tTLS\tKEY EXCHANGE\tCOUNT")
	for i, e := range s.Edges {
		if i == top {
			fmt.Fprintf(tw, "...\t%d more\t\t\t\t\t\n", len(s.Edges)-top)
			break
		}
		g := e.Group
		if g == "" {
			g = "-"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s -> %s:%d\t%s\t%s\t%d\n", e.Risk, e.Verdict, e.USG2026.Urgency, e.Client, e.Server, e.ServerPort,
			strings.TrimPrefix(e.Version, "TLS "), g, e.Count)
	}
	tw.Flush()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
