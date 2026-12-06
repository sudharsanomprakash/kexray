// Package k8s resolves IP addresses to Kubernetes workloads using the API
// server directly (pods, services, nodes), without client-go.
package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sudharsanomprakash/kexray/internal/inventory"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// Resolver keeps an IP -> workload map refreshed from the API server.
type Resolver struct {
	base    string
	token   string
	client  *http.Client
	mu      sync.RWMutex
	byIP    map[netip.Addr]inventory.Endpoint
	refresh time.Duration
	log     *slog.Logger
	// Fallback labels addresses not found in the cluster.
	Fallback inventory.Resolver
}

// InCluster builds a resolver from the pod's service account. It returns an
// error when not running inside Kubernetes.
func InCluster(log *slog.Logger) (*Resolver, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("not running in a Kubernetes pod")
	}
	token, err := os.ReadFile(saDir + "/token")
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}
	return New("https://"+net.JoinHostPort(host, port), strings.TrimSpace(string(token)), c, log), nil
}

// New builds a resolver against an explicit API base URL.
func New(base, token string, c *http.Client, log *slog.Logger) *Resolver {
	if log == nil {
		log = slog.Default()
	}
	return &Resolver{base: base, token: token, client: c, byIP: map[netip.Addr]inventory.Endpoint{},
		refresh: 30 * time.Second, log: log, Fallback: inventory.IPResolver{}}
}

// Resolve implements inventory.Resolver.
func (r *Resolver) Resolve(a netip.Addr) inventory.Endpoint {
	a = a.Unmap()
	r.mu.RLock()
	e, ok := r.byIP[a]
	r.mu.RUnlock()
	if ok {
		return e
	}
	return r.Fallback.Resolve(a)
}

// Run refreshes the map until ctx is cancelled. Call Refresh first if the
// map must be populated before traffic is classified.
func (r *Resolver) Run(ctx context.Context) {
	t := time.NewTicker(r.refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.Refresh(ctx); err != nil {
				r.log.Warn("kubernetes refresh failed", "err", err)
			}
		}
	}
}

type objectMeta struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

type podList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			HostNetwork bool `json:"hostNetwork"`
		} `json:"spec"`
		Status struct {
			PodIPs []struct {
				IP string `json:"ip"`
			} `json:"podIPs"`
			PodIP string `json:"podIP"`
		} `json:"status"`
	} `json:"items"`
}

type serviceList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			ClusterIPs []string `json:"clusterIPs"`
		} `json:"spec"`
	} `json:"items"`
}

type nodeList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Status   struct {
			Addresses []struct {
				Type    string `json:"type"`
				Address string `json:"address"`
			} `json:"addresses"`
		} `json:"status"`
	} `json:"items"`
}

// Refresh rebuilds the IP map from the API server.
func (r *Resolver) Refresh(ctx context.Context) error {
	m := map[netip.Addr]inventory.Endpoint{}
	put := func(ip string, e inventory.Endpoint) {
		if a, err := netip.ParseAddr(ip); err == nil {
			e.IP = a.String()
			m[a.Unmap()] = e
		}
	}
	if err := paginate(ctx, r, "/api/v1/nodes", func(raw []byte) (string, error) {
		var l nodeList
		if err := json.Unmarshal(raw, &l); err != nil {
			return "", err
		}
		for _, n := range l.Items {
			for _, a := range n.Status.Addresses {
				if a.Type == "InternalIP" || a.Type == "ExternalIP" {
					put(a.Address, inventory.Endpoint{Kind: "node", Workload: n.Metadata.Name})
				}
			}
		}
		return l.Metadata.Continue, nil
	}); err != nil {
		return err
	}
	if err := paginate(ctx, r, "/api/v1/services", func(raw []byte) (string, error) {
		var l serviceList
		if err := json.Unmarshal(raw, &l); err != nil {
			return "", err
		}
		for _, s := range l.Items {
			for _, ip := range s.Spec.ClusterIPs {
				if ip != "None" {
					put(ip, inventory.Endpoint{Kind: "service", Namespace: s.Metadata.Namespace, Workload: s.Metadata.Name})
				}
			}
		}
		return l.Metadata.Continue, nil
	}); err != nil {
		return err
	}
	if err := paginate(ctx, r, "/api/v1/pods", func(raw []byte) (string, error) {
		var l podList
		if err := json.Unmarshal(raw, &l); err != nil {
			return "", err
		}
		for _, p := range l.Items {
			if p.Spec.HostNetwork {
				continue // shares the node IP; keep the node label
			}
			e := inventory.Endpoint{Kind: "pod", Namespace: p.Metadata.Namespace, Workload: WorkloadName(p.Metadata.Name, p.Metadata.OwnerReferences)}
			ips := []string{p.Status.PodIP}
			for _, x := range p.Status.PodIPs {
				ips = append(ips, x.IP)
			}
			for _, ip := range ips {
				put(ip, e)
			}
		}
		return l.Metadata.Continue, nil
	}); err != nil {
		return err
	}
	r.mu.Lock()
	r.byIP = m
	r.mu.Unlock()
	r.log.Debug("kubernetes map refreshed", "addresses", len(m))
	return nil
}

func paginate(ctx context.Context, r *Resolver, path string, handle func([]byte) (string, error)) error {
	cont := ""
	for i := 0; i < 1000; i++ {
		q := url.Values{"limit": {"500"}}
		if cont != "" {
			q.Set("continue", cont)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+path+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+r.token)
		req.Header.Set("Accept", "application/json")
		resp, err := r.client.Do(req)
		if err != nil {
			return err
		}
		raw, err := readAll(resp)
		if err != nil {
			return fmt.Errorf("GET %s: %w", path, err)
		}
		cont, err = handle(raw)
		if err != nil {
			return fmt.Errorf("decoding %s: %w", path, err)
		}
		if cont == "" {
			return nil
		}
	}
	return fmt.Errorf("GET %s: too many pages", path)
}

func readAll(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
		if b.Len() > 256<<20 {
			return nil, fmt.Errorf("response too large")
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s: %.200s", resp.Status, b.String())
	}
	return []byte(b.String()), nil
}

// WorkloadName derives the controlling workload name from a pod's owners:
// ReplicaSet "web-5d9f8c7b4" -> Deployment "web"; StatefulSet/DaemonSet/Job
// names are used as-is; bare pods keep their own name.
func WorkloadName(pod string, owners []struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}) string {
	if len(owners) == 0 {
		return pod
	}
	o := owners[0]
	if o.Kind == "ReplicaSet" {
		if i := strings.LastIndexByte(o.Name, '-'); i > 0 {
			return o.Name[:i]
		}
	}
	return o.Name
}
