package po0fw

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
)

const token = "pgnfw_test-123"
const status = `{"enabled":true,"currentIp":"203.0.113.42","limit":7,"whitelist":[{"ip":"203.0.113.0\/24","slot":0},{"ip":"198.51.100.0/24","slot":null},"192.0.2.5"]}`

func testClient(t *testing.T) *Client {
	t.Helper()
	c := New(func() (control.Func, error) {
		return func(network, address string, _ syscall.RawConn) error {
			if network != "tcp4" {
				t.Errorf("unexpected network %s", network)
			}
			return nil
		}, nil
	})
	if c.http.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("environment proxy enabled")
	}
	return c
}

func TestStatusTLS(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != "/api/"+token {
			t.Error(r.Method, r.URL)
		}
		fmt.Fprint(w, status)
	}))
	defer s.Close()
	c := testClient(t)
	c.http.Transport.(*http.Transport).TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig
	r, err := c.Status(t.Context(), Config{Token: token, Bases: []string{s.URL + "/api/"}})
	if err != nil || calls.Load() != 1 || !*r.Enabled || r.Limit != 7 || r.CurrentIP != "203.0.113.42" || len(r.Entries) != 3 || *r.Entries[0].Slot != 0 || r.Entries[1].Slot != nil || r.Entries[2].IP != "192.0.2.5" {
		t.Fatal(r, err)
	}
}

func TestSync(t *testing.T) {
	for _, tt := range []struct {
		name        string
		slot        int32
		read, force bool
		body, want  string
	}{
		{"auto", Auto, true, false, status, "GET"},
		{"fixed", 0, true, false, status, "GET"},
		{"move", 2, true, false, status, "GET POST?slot=2"},
		{"legacy", 0, true, false, strings.Replace(status, `"slot":0`, `"slot":null`, 1), "GET POST?slot=0"},
		{"miss", Auto, true, false, strings.Replace(status, "113.42", "114.42", 1), "GET POST"},
		{"forced", Auto, true, true, status, "POST"},
		{"no-read", 0, false, false, status, "POST?slot=0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			var mu sync.Mutex
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				path := "/" + token
				if r.Method == "POST" {
					path += "/add"
				}
				if r.URL.Path != path {
					t.Error(r.URL)
				}
				calls = append(calls, r.Method+strings.TrimPrefix(r.URL.RequestURI(), path))
				fmt.Fprint(w, tt.body)
			}))
			defer s.Close()
			r, err := testClient(t).Sync(t.Context(), Config{Token: token, Bases: []string{s.URL}, Slot: tt.slot, ReadBeforeWrite: tt.read}, tt.force)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || strings.Join(calls, " ") != tt.want || r.Skipped != (tt.want == "GET") {
				t.Fatal(calls, r, err)
			}
		})
	}
}

func TestPermanentErrors(t *testing.T) {
	for _, tt := range []struct {
		code       int
		body, want string
	}{
		{403, `{"message":"occupied"}`, "conflict"},
		{400, `{"message":"bad slot"}`, "bad slot"},
		{401, `{"error":"invalid pgnfw_test-123"}`, "invalid"},
		{422, "rejected", "rejected"},
		{400, `"Error"`, "Error"},
		{302, "", "redirect"},
		{200, `{"enabled":false}`, "disabled"},
		{200, "<html>login</html>", "invalid"},
	} {
		t.Run(fmt.Sprint(tt.code, tt.want), func(t *testing.T) {
			var n atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				if tt.code == 302 {
					w.Header().Set("Location", "/other")
				}
				w.WriteHeader(tt.code)
				fmt.Fprint(w, tt.body)
			}))
			defer s.Close()
			r, err := testClient(t).Sync(t.Context(), Config{Token: token, Bases: []string{s.URL}, ReadBeforeWrite: tt.code == 200}, false)
			if n.Load() != 1 || err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), token) || r.Conflict != (tt.code == 403) {
				t.Fatal(n.Load(), r, err)
			}
		})
	}
}

func TestFailover(t *testing.T) {
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, status) }))
	defer backup.Close()
	for _, code := range []int{500, 400, 429, 0} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Error", code) }))
			if code == 0 {
				primary.Close()
			} else {
				defer primary.Close()
			}
			r, err := testClient(t).Status(t.Context(), Config{Token: token, Bases: []string{primary.URL, backup.URL}})
			if err != nil || r.Endpoint != backup.URL {
				t.Fatal(r, err)
			}
		})
	}
}

func TestFailClosed(t *testing.T) {
	var n atomic.Int32
	c := New(func() (control.Func, error) { n.Add(1); return nil, nil })
	_, err := c.Status(t.Context(), Config{Token: token, Bases: []string{"http://127.0.0.1:1"}})
	if err == nil || n.Load() != 3 || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "interface") {
		t.Fatal(err, n.Load())
	}
}

func TestInput(t *testing.T) {
	cfg, err := normalize(Config{Token: token, Bases: []string{"https://a/api/" + token + "/add?slot=1, https://b///\nhttps://c/add/ https://a/api"}})
	if err != nil || !slices.Equal(cfg.Bases, []string{"https://a/api", "https://b", "https://c"}) {
		t.Fatal(cfg, err)
	}
	cfg, err = normalize(Config{Token: token})
	if err != nil || !slices.Equal(cfg.Bases, defaults) || Mask(token) != "pgnfw_test..." || strings.Contains(Mask("pgnfw_a"), "pgnfw_a") {
		t.Fatal(cfg, err)
	}
	for _, bad := range []string{"", "pgnfw_", "pgnfw_../", "pgnfw_x?", "pgnfw_#", "bad"} {
		if _, err := normalize(Config{Token: bad}); err == nil {
			t.Error(bad)
		}
	}
	for _, bad := range []string{"file:///api", "https://user:pass@abc", "https://a/api/" + token + "/other"} {
		if _, err := normalize(Config{Token: token, Bases: []string{bad}}); err == nil {
			t.Error(bad)
		}
	}
	if !SameC24("192.0.2.0/24", "192.0.2.255") || SameC24("192.0.3.1", "192.0.2.255") || SameC24("::1", "::1") || SameC24("bad", "bad") {
		t.Fatal("C24")
	}
}

func TestWatcherLifecycle(t *testing.T) {
	hits := make(chan string, 10)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits <- r.URL.RawQuery; fmt.Fprint(w, status) }))
	defer s.Close()
	w := NewWatcher(testClient(t))
	defer w.Stop()
	w.minute = 80 * time.Millisecond
	w.debounce = 10 * time.Millisecond
	var notify func()
	var active atomic.Int32
	w.register = func(f func()) func() { notify = f; active.Add(1); return func() { active.Add(-1) } }
	cfg := WatchConfig{Enabled: true, AutoOnNetworkChange: true, Config: Config{Slot: 1, Token: token, Bases: []string{s.URL}}}
	if err := w.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		notify()
	}
	await := func(want string) {
		select {
		case q := <-hits:
			if q != want {
				t.Fatalf("got %q want %q", q, want)
			}
		case <-time.After(time.Second):
			t.Fatal("sync timeout")
		}
	}
	await("slot=1")
	cfg.Slot = Auto
	cfg.AutoOnNetworkChange = false
	cfg.IntervalMinutes = 1
	if err := w.Configure(cfg); err != nil || active.Load() != 0 {
		t.Fatal(err, active.Load())
	}
	notify()
	await("")
	cfg.Slot = -2
	if err := w.Configure(cfg); err != nil || w.cancel != nil {
		t.Fatal(err)
	}
	select {
	case <-hits:
		t.Fatal("sync after unbind")
	case <-time.After(120 * time.Millisecond):
	}
	cfg.Slot = 0
	cfg.AutoOnNetworkChange = true
	if err := w.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	done := w.done
	w.Stop()
	w.Stop()
	select {
	case <-done:
	default:
		t.Fatal("watcher still running")
	}
	if active.Load() != 0 {
		t.Fatal("callback leaked")
	}
}

func TestWatchCancelInFlight(t *testing.T) {
	entered := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done() }))
	defer s.Close()
	w := NewWatcher(testClient(t))
	defer w.Stop()
	w.minute = time.Millisecond
	if err := w.Configure(WatchConfig{Enabled: true, IntervalMinutes: 1, Config: Config{Token: token, Bases: []string{s.URL}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("ticker did not start")
	}
	stop, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	w.Stop()
	if stop.Err() != nil {
		t.Fatal("stop did not cancel request")
	}
}

func TestConcurrentSync(t *testing.T) {
	var writes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writes.Add(1)
		}
		if writes.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
			fmt.Fprint(w, `{"enabled":true,"currentIp":"203.0.113.42","whitelist":[]}`)
		} else {
			fmt.Fprint(w, status)
		}
	}))
	defer server.Close()
	c := testClient(t)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if _, err := c.Sync(t.Context(), Config{Token: token, Bases: []string{server.URL}, ReadBeforeWrite: true}, false); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if writes.Load() != 1 {
		t.Fatalf("expected one POST, got %d", writes.Load())
	}
}
