package rpc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"

	"ThroneCore/gen"
	"ThroneCore/internal/po0fw"

	"github.com/sagernet/sing/common/control"
	"google.golang.org/protobuf/proto"
)

// Exercise the framed channel's dispatch and the proto2 presence bits. Slot
// zero and a missing (FIFO) slot must survive the round trip as distinct values.
func TestPo0Dispatch(t *testing.T) {
	original := po0Client
	po0Client = po0fw.New(func() (control.Func, error) {
		return func(string, string, syscall.RawConn) error { return nil }, nil
	})
	defer func() { po0Client = original }()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("unexpected write")
		}
		fmt.Fprint(w, `{"enabled":true,"currentIp":"192.0.2.9","limit":6,"whitelist":[{"ip":"192.0.2.0/24","slot":0},"198.51.100.0/24"]}`)
	}))
	defer s.Close()
	call := func(name string, req, resp proto.Message) {
		t.Helper()
		b, err := proto.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		out, err := dispatch(name, b)
		if err != nil {
			t.Fatal(err)
		}
		if err = proto.Unmarshal(out, resp); err != nil {
			t.Fatal(err)
		}
	}
	token, bases := To("pgnfw_rpc_test"), []string{s.URL}
	status := new(gen.Po0StatusResp)
	call("Po0Status", &gen.Po0StatusReq{Token: token, ApiBases: bases}, status)
	if status.GetError() != "" || !status.GetFirewallEnabled() || !status.GetCurrentIpWhitelisted() || status.GetLimit() != 6 || !status.GetHasMatchedSlot() || status.GetMatchedSlot() != 0 || len(status.Entries) != 2 || !status.Entries[0].GetHasSlot() || status.Entries[1].GetHasSlot() {
		t.Fatal(status)
	}
	sync := new(gen.Po0SyncResp)
	call("Po0Sync", &gen.Po0SyncReq{Token: token, ApiBases: bases, Slot: To(int32(0)), ReadBeforeWrite: To(true)}, sync)
	if !sync.GetSkippedWrite() || !sync.GetMatched() || !sync.GetHasMatchedSlot() || sync.GetEndpointUsed() != s.URL {
		t.Fatal(sync)
	}
	call("Po0Sync", &gen.Po0SyncReq{Token: token, ApiBases: bases}, sync)
	if sync.GetError() == "" {
		t.Fatal("missing slot should not write")
	}
	watch := new(gen.ErrorResp)
	defer po0Watcher.Stop()
	for _, slot := range []int32{-1, -2} {
		call("Po0ConfigureWatch", &gen.Po0WatchReq{Enabled: To(true), Token: token, ApiBases: bases, Slot: To(slot)}, watch)
		if watch.GetError() != "" {
			t.Fatal(watch)
		}
	}
}
