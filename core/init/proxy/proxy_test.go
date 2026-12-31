package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/3panel-dev/3panel/core/global"
	"github.com/sirupsen/logrus"
)

// TestLocalClientConcurrentBuild guards the sync.Once construction of the
// shared local client: every caller must observe the same instance and the
// construction must be safe under concurrent use.
func TestLocalClientConcurrentBuild(t *testing.T) {
	const n = 32
	clients := make([]*http.Client, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			clients[i] = LocalClient()
		}(i)
	}
	wg.Wait()

	if clients[0] == nil {
		t.Fatal("LocalClient returned nil")
	}
	for i, c := range clients {
		if c != clients[0] {
			t.Fatalf("goroutine %d got a different client instance", i)
		}
	}
}

// TestLocalAgentProxyConcurrent hammers the reverse proxy with concurrent
// requests against a healthy unix-socket backend (200) and a dead socket
// (502). The 502 body must stay generic: the dial error would otherwise
// leak the agent socket path to the client.
func TestLocalAgentProxyConcurrent(t *testing.T) {
	if global.LOG == nil {
		global.LOG = logrus.New()
	}

	sock := filepath.Join(t.TempDir(), "agent.sock")
	t.Setenv("PANEL_AGENT_SOCK", sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	go func() { _ = http.Serve(ln, backend) }()
	t.Cleanup(func() { _ = ln.Close() })

	Init()
	if LocalAgentProxy == nil {
		t.Fatal("Init did not set LocalAgentProxy")
	}

	proxyConcurrent(t, 16, http.StatusOK, "")

	// Dead socket: close the backend, point SockPath at a missing socket and
	// re-Init (fresh transport, empty pool) so every request re-dials and
	// hits the ErrorHandler. The 502 body must not mention the socket path.
	_ = ln.Close()
	deadSock := filepath.Join(t.TempDir(), "missing.sock")
	t.Setenv("PANEL_AGENT_SOCK", deadSock)
	Init()
	proxyConcurrent(t, 16, http.StatusBadGateway, deadSock)
}

func proxyConcurrent(t *testing.T, n, wantCode int, mustNotContain string) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/v2/dashboard/carousel", nil)
			rec := httptest.NewRecorder()
			LocalAgentProxy.ServeHTTP(rec, req)
			if rec.Code != wantCode {
				errs <- "want code " + strconv.Itoa(wantCode) + ", got " + strconv.Itoa(rec.Code) + " body=" + rec.Body.String()
				return
			}
			if mustNotContain != "" && strings.Contains(rec.Body.String(), mustNotContain) {
				errs <- "body leaked socket path: " + rec.Body.String()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}
