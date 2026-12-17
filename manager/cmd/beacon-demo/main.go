// Command beacon-demo serves a local walkthrough with synthetic data. It
// deliberately does not start the manager or load its environment settings.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/web"
)

func main() {
	port := flag.Int("port", 8080, "local TCP port (0 selects a free port)")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("usage: beacon-demo [-port number]")
	}
	handler, err := demo()
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Beacon demo (synthetic data) at http://%s/\n", ln.Addr())
	srv := http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
	log.Fatal(srv.Serve(ln))
}

// The demo has no enrolled networks or active probes. Show their empty states.
type emptyAdmin struct{}

func (emptyAdmin) ListNetworks(context.Context, string) ([]northbound.NetworkInfo, error) {
	return nil, nil
}

func (emptyAdmin) ActiveProbes(context.Context) ([]northbound.ProbeInfo, error) {
	return nil, nil
}

func demo() (http.Handler, error) {
	mem := store.NewMemory()
	for _, n := range fixtures.Nodes25() {
		if err := mem.Upsert(context.Background(), n); err != nil {
			return nil, err
		}
	}
	ui := web.HandlerWithAdmin(mem, emptyAdmin{}, emptyAdmin{})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "This demo is read-only.", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/fleet?sample=1", http.StatusFound)
		case "/fleet", "/fleet/device", "/fleet/source", "/nodes", "/nodes/detail", "/networks", "/probes", "/static/beacon.css", "/healthz":
			ui.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}), nil
}
