package server

import (
	"fmt"
	"html/template"
	"io"
	"sort"

	"github.com/sudharsanomprakash/kexray/internal/inventory"
	"github.com/sudharsanomprakash/kexray/internal/policy"
)

type verdictRow struct {
	Verdict inventory.Verdict
	Info    inventory.VerdictInfo
	Count   uint64
	Pct     float64
}

type reportData struct {
	Scope, Version string
	S              inventory.Snapshot
	Verdicts       []verdictRow
	Edges          []inventory.Edge
	MoreEdges      int
	Servers        []inventory.ServerSummary
	Groups         []groupRow
	USG            []usgRow
}

type usgRow struct {
	Urgency policy.Urgency
	Count   uint64
	Pct     float64
}

type groupRow struct {
	Name  string
	Count uint64
	Pct   float64
}

// WriteReport renders the HTML readiness report.
func WriteReport(w io.Writer, s inventory.Snapshot, scope, version string) error {
	d := reportData{Scope: scope, Version: version, S: s, Servers: s.Servers}
	for v, info := range inventory.Verdicts {
		n := s.ByVerdict[v]
		if n == 0 {
			continue
		}
		d.Verdicts = append(d.Verdicts, verdictRow{v, info, n, pct(n, s.Handshakes)})
	}
	sort.Slice(d.Verdicts, func(i, j int) bool { return d.Verdicts[i].Info.Risk < d.Verdicts[j].Info.Risk })
	for g, n := range s.ByGroup {
		d.Groups = append(d.Groups, groupRow{g, n, pct(n, s.Observed)})
	}
	sort.Slice(d.Groups, func(i, j int) bool { return d.Groups[i].Count > d.Groups[j].Count })
	for _, u := range policy.Urgencies {
		if n := s.ByUSG2026[u]; n > 0 {
			d.USG = append(d.USG, usgRow{u, n, pct(n, s.Handshakes)})
		}
	}
	d.Edges = s.Edges
	if len(d.Edges) > 200 {
		d.MoreEdges = len(d.Edges) - 200
		d.Edges = d.Edges[:200]
	}
	if len(d.Servers) > 100 {
		d.Servers = d.Servers[:100]
	}
	return reportTmpl.Execute(w, d)
}

func pct(n, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"pct1":   func(f float64) string { return fmt.Sprintf("%.1f%%", f) },
	"ratio":  func(f float64) string { return fmt.Sprintf("%.0f%%", 100*f) },
	"info":   func(v inventory.Verdict) inventory.VerdictInfo { return inventory.Verdicts[v] },
	"ts":     func(s inventory.Snapshot) string { return s.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC") },
	"since":  func(s inventory.Snapshot) string { return s.Since.UTC().Format("2006-01-02 15:04 UTC") },
	"riskcl": riskClass,
	"urgcl":  urgencyClass,
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>kexray: post-quantum TLS readiness{{if .Scope}} for {{.Scope}}{{end}}</title>
<style>
:root{--bg:#f7f8fa;--card:#fff;--ink:#14171f;--mute:#5d6472;--line:#e3e6ec;--ok:#1f7a4d;--okbg:#e5f4ec;--mid:#9a6200;--midbg:#fdf1dc;--bad:#b42318;--badbg:#fde8e7;--info:#2c5fb3;--infobg:#e8effb}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--ink:#e8eaef;--mute:#9aa1ad;--line:#2a2f3a;--okbg:#12301f;--ok:#5fd39a;--midbg:#3a2c0d;--mid:#f0b54a;--badbg:#3d1512;--bad:#ff8a80;--infobg:#14284a;--info:#8fb4ff}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
main{max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.sub{color:var(--mute);margin:0 0 20px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.kpi .l{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}.kpi .v{font-size:28px;font-weight:650;margin-top:2px}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line);margin:8px 0 6px}
.bar span{display:block;height:100%}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mute);font-weight:600;background:var(--bg)}
tr:last-child td{border-bottom:0}td.n{text-align:right;font-variant-numeric:tabular-nums}
.b{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.ok{background:var(--okbg);color:var(--ok)}.mid{background:var(--midbg);color:var(--mid)}.bad{background:var(--badbg);color:var(--bad)}.info{background:var(--infobg);color:var(--info)}
.fix{color:var(--mute);font-size:12px;margin-top:2px}
code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace}
.legend{display:flex;flex-wrap:wrap;gap:14px;color:var(--mute);font-size:12px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
footer{color:var(--mute);font-size:12px;margin-top:28px;border-top:1px solid var(--line);padding-top:12px}
</style></head><body><main>
<h1>Post-quantum TLS readiness{{if .Scope}}: {{.Scope}}{{end}}</h1>
<p class="sub">Negotiated key exchange observed passively on the wire · {{since .S}} → {{ts .S}}</p>
<div class="kpis">
 <div class="kpi"><div class="l">PQ readiness</div><div class="v">{{ratio .S.Readiness}}</div><div class="fix">{{.S.QuantumSafe}} of {{.S.Observed}} observed handshakes used ML-KEM</div></div>
 <div class="kpi"><div class="l">Risk score</div><div class="v">{{.S.RiskScore}}<span style="font-size:15px;color:var(--mute)">/100</span></div><div class="fix">harvest-now-decrypt-later exposure, weighted by traffic</div></div>
 <div class="kpi"><div class="l">Handshakes</div><div class="v">{{.S.Handshakes}}</div><div class="fix">{{len .S.Edges}} distinct connections</div></div>
 <div class="kpi"><div class="l">Servers</div><div class="v">{{len .S.Servers}}</div><div class="fix">workloads accepting TLS</div></div>
</div>

<h2>Verdicts</h2>
<div class="bar">{{range .Verdicts}}<span class="{{riskcl .Info.Risk}}" style="width:{{pct1 .Pct}};background:currentColor" title="{{.Verdict}}: {{.Count}}"></span>{{end}}</div>
<div class="legend">{{range .Verdicts}}<span class="{{riskcl .Info.Risk}}" style="background:none"><i style="background:currentColor"></i><span style="color:var(--ink)">{{.Info.Title}} — {{.Count}} ({{pct1 .Pct}})</span></span>{{end}}</div>

<h2>U.S. joint statement of Dec 30, 2026</h2>
<p class="fix">Tiers from the USG Follow-Up Joint Statement on Post Quantum Cryptography (ODNI, ONCD, NSA, CISA, NIST). The statement also asks to put high-value assets first; combine this with your asset inventory.</p>
<table><thead><tr><th>Tier</th><th class="n">Handshakes</th><th class="n">Share</th></tr></thead><tbody>
{{range .USG}}<tr><td><span class="b {{urgcl .Urgency}}">{{.Urgency}}</span> {{.Urgency.Title}}</td><td class="n">{{.Count}}</td><td class="n">{{pct1 .Pct}}</td></tr>
{{end}}</tbody></table>

<h2>Servers, worst first</h2>
<table><thead><tr><th>Server workload</th><th>Ports</th><th class="n">Clients</th><th class="n">Handshakes</th><th class="n">PQ readiness</th><th>Worst finding</th></tr></thead><tbody>
{{range .Servers}}<tr><td><code>{{.Server}}</code> <span class="fix">{{.Server.Kind}}</span></td><td>{{range $i,$p := .Ports}}{{if $i}}, {{end}}{{$p}}{{end}}</td><td class="n">{{.Clients}}</td><td class="n">{{.Handshakes}}</td><td class="n">{{ratio .Readiness}}</td><td><span class="b {{riskcl .WorstRisk}}">risk {{.WorstRisk}}</span></td></tr>
{{end}}</tbody></table>

<h2>Connections and remediation</h2>
<table><thead><tr><th>Verdict</th><th>Client → Server</th><th>TLS</th><th>Key exchange</th><th class="n">Handshakes</th></tr></thead><tbody>
{{range .Edges}}{{$i := info .Verdict}}<tr>
<td><span class="b {{riskcl .Risk}}">{{.Verdict}}</span> <span class="b {{urgcl .USG2026.Urgency}}" title="Dec 30, 2026 USG joint statement">{{.USG2026.Urgency}}</span><div class="fix" style="max-width:420px">{{$i.Remediation}}</div>{{range .USG2026.Findings}}{{if ge .Urgency 3}}<div class="fix" style="max-width:420px">{{.Part}} {{.Alg}}: {{.Reason}}</div>{{end}}{{end}}</td>
<td><code>{{.Client}}</code> → <code>{{.Server}}:{{.ServerPort}}</code>{{if .SNI}}<div class="fix">SNI {{.SNI}}</div>{{end}}</td>
<td>{{.Version}}<div class="fix">{{.CipherSuite}}</div></td>
<td><code>{{if .Group}}{{.Group}}{{else}}—{{end}}</code>{{if .HRR}}<div class="fix">needed HelloRetryRequest (+1 RTT)</div>{{end}}{{if .CertKeyAlg}}<div class="fix">cert {{.CertKeyAlg}} / {{.CertSigAlg}} (quantum-vulnerable)</div>{{end}}</td>
<td class="n">{{.Count}}</td></tr>
{{end}}</tbody></table>
{{if .MoreEdges}}<p class="fix">{{.MoreEdges}} more connections in <code>/api/v1/snapshot</code> and <code>/cbom.json</code>.</p>{{end}}

<h2>Key-exchange groups negotiated</h2>
<table><thead><tr><th>Group</th><th class="n">Handshakes</th><th class="n">Share</th></tr></thead><tbody>
{{range .Groups}}<tr><td><code>{{.Name}}</code></td><td class="n">{{.Count}}</td><td class="n">{{pct1 .Pct}}</td></tr>{{end}}
</tbody></table>

<footer>kexray {{.Version}} · Evidence is passive observation of cleartext handshake fields; no traffic is decrypted and no payload is stored.
TLS 1.3 server certificates are encrypted on the wire, so authentication algorithms are only reported for TLS 1.2 and below.
Machine-readable: <code>/cbom.json</code> (CycloneDX 1.6 CBOM) · <code>/api/v1/snapshot</code> · <code>/metrics</code></footer>
</main></body></html>`))

func urgencyClass(u policy.Urgency) string {
	switch u {
	case policy.MitigateImmediately:
		return "bad"
	case policy.TransitionQuickly:
		return "mid"
	case policy.Migrated:
		return "ok"
	}
	return "info"
}

func riskClass(r int) string {
	switch {
	case r == 0:
		return "ok"
	case r <= 50:
		return "info"
	case r <= 65:
		return "mid"
	}
	return "bad"
}
