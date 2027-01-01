package demo_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sudharsanomprakash/kexray/internal/cbom"
	"github.com/sudharsanomprakash/kexray/internal/demo"
	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/policy"
	"github.com/sudharsanomprakash/kexray/internal/server"
)

func TestDemoEndToEnd(t *testing.T) {
	inv := inventory.New(0)
	p, err := demo.Run(inv, "")
	if err != nil {
		t.Fatal(err)
	}
	s := inv.Snapshot()
	want := map[inventory.Verdict]uint64{
		inventory.VerdictQuantumSafe: 85, inventory.VerdictServerGap: 37,
		inventory.VerdictClientGap: 18, inventory.VerdictLegacyTLS: 30, inventory.VerdictNoPFS: 6,
	}
	wantUSG := map[policy.Urgency]uint64{policy.Migrated: 85, policy.TransitionQuickly: 85, policy.NotListed: 6}
	for u, n := range wantUSG {
		if s.ByUSG2026[u] != n {
			t.Errorf("USG 2026 %s: got %d want %d", u, s.ByUSG2026[u], n)
		}
	}
	for v, n := range want {
		if s.ByVerdict[v] != n {
			t.Errorf("%s = %d, want %d", v, s.ByVerdict[v], n)
		}
	}
	b, err := cbom.Render(s, cbom.Options{ToolVersion: "test", Scope: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || doc["specVersion"] != "1.6" {
		t.Fatalf("bad CBOM: %v", err)
	}
	var html, metrics bytes.Buffer
	if err := server.WriteReport(&html, s, "demo", "test"); err != nil {
		t.Fatal(err)
	}
	server.WriteMetrics(&metrics, s, p.Stats)
	for _, want := range []string{`verdict="quantum-safe"`, "kexray_pq_readiness_ratio 0.48", `server_workload="mainframe-bridge"`} {
		if !strings.Contains(metrics.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if !strings.Contains(html.String(), "finance/mainframe-bridge") {
		t.Error("report missing worst server")
	}
}
