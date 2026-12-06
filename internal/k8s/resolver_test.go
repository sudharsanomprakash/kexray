package k8s

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestRefreshAndResolve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/nodes":
			w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"node-a"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.10"},{"type":"Hostname","address":"node-a"}]}}]}`))
		case "/api/v1/services":
			w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"payments","namespace":"shop"},"spec":{"clusterIPs":["10.96.4.2"]}},{"metadata":{"name":"hl","namespace":"shop"},"spec":{"clusterIPs":["None"]}}]}`))
		case "/api/v1/pods":
			if r.URL.Query().Get("continue") == "" {
				w.Write([]byte(`{"metadata":{"continue":"p2"},"items":[{"metadata":{"name":"web-5d9f8c7b4-x2x9q","namespace":"shop","ownerReferences":[{"kind":"ReplicaSet","name":"web-5d9f8c7b4"}]},"spec":{},"status":{"podIP":"10.244.1.7","podIPs":[{"ip":"10.244.1.7"},{"ip":"fd00::7"}]}}]}`))
				return
			}
			w.Write([]byte(`{"metadata":{},"items":[{"metadata":{"name":"db-0","namespace":"data","ownerReferences":[{"kind":"StatefulSet","name":"db"}]},"spec":{},"status":{"podIP":"10.244.2.3"}},{"metadata":{"name":"kube-proxy-abc","namespace":"kube-system"},"spec":{"hostNetwork":true},"status":{"podIP":"10.0.0.10"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	r := New(srv.URL, "tok", srv.Client(), nil)
	if err := r.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"10.244.1.7": "shop/web",
		"fd00::7":    "shop/web",
		"10.244.2.3": "data/db",
		"10.96.4.2":  "shop/payments",
		"10.0.0.10":  "node-a", // hostNetwork pod must not override the node label
		"8.8.8.8":    "8.8.8.8",
	}
	for ip, want := range cases {
		if got := r.Resolve(netip.MustParseAddr(ip)).String(); got != want {
			t.Errorf("%s: got %q want %q", ip, got, want)
		}
	}
}
