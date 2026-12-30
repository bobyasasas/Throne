package rpc

import (
	"context"
	"net"
	"time"

	"ThroneCore/gen"
	"ThroneCore/internal/netmon"
	"ThroneCore/internal/po0fw"
	"ThroneCore/internal/scan"

	"github.com/sagernet/sing/common/control"
)

// Unlike scanEgress, never permit an unbound fallback or a mark alone.
// Reject point-to-point tunnels even if another VPN becomes the default route.
var po0Client = po0fw.New(func() (control.Func, error) {
	iface := netmon.DefaultInterface()
	if iface == nil || iface.Index <= 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return nil, scan.ErrNoEgress
	}
	bind := control.BindToInterface(netmon.Finder(), iface.Name, iface.Index)
	if mark := autoRedirectMark.Load(); mark != 0 {
		bind = control.Append(bind, control.RoutingMark(mark))
	}
	return bind, nil
})
var po0Watcher = po0fw.NewWatcher(po0Client)

func po0Entries(r po0fw.Result) []*gen.Po0WhitelistEntry {
	entries := make([]*gen.Po0WhitelistEntry, 0, len(r.Entries))
	for _, e := range r.Entries {
		entries = append(entries, &gen.Po0WhitelistEntry{Ip: To(e.IP), HasSlot: To(e.Slot != nil), Slot: e.Slot})
	}
	return entries
}

func (s *server) Po0Status(ctx context.Context, in *gen.Po0StatusReq) (*gen.Po0StatusResp, error) {
	ctx, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	defer cancel()
	r, err := po0Client.Status(ctx, po0fw.Config{Token: in.GetToken(), Bases: in.GetApiBases()})
	matched, slot := r.Match(po0fw.Auto)
	out := &gen.Po0StatusResp{
		FirewallEnabled:      r.Enabled,
		CurrentIp:            To(r.CurrentIP),
		Limit:                To(r.Limit),
		Entries:              po0Entries(r),
		CurrentIpWhitelisted: To(matched),
		MatchedSlot:          slot,
		HasMatchedSlot:       To(slot != nil),
		EndpointUsed:         To(r.Endpoint),
	}
	if err != nil {
		out.Error = To(err.Error())
	}
	return out, nil
}

func (s *server) Po0Sync(ctx context.Context, in *gen.Po0SyncReq) (*gen.Po0SyncResp, error) {
	ctx, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	defer cancel()
	r, err := po0Client.Sync(ctx, po0fw.Config{
		Token:           in.GetToken(),
		Bases:           in.GetApiBases(),
		Slot:            in.GetSlot(),
		ReadBeforeWrite: in.GetReadBeforeWrite(),
	}, in.GetForce())
	matched, slot := r.Match(in.GetSlot())
	out := &gen.Po0SyncResp{
		Conflict:         To(r.Conflict),
		FirewallDisabled: To(r.Enabled != nil && !*r.Enabled),
		SkippedWrite:     To(r.Skipped),
		CurrentIp:        To(r.CurrentIP),
		Limit:            To(r.Limit),
		Entries:          po0Entries(r),
		Matched:          To(matched),
		MatchedSlot:      slot,
		HasMatchedSlot:   To(slot != nil),
		EndpointUsed:     To(r.Endpoint),
	}
	if err != nil {
		out.Error = To(err.Error())
	}
	return out, nil
}

func (s *server) Po0ConfigureWatch(_ context.Context, in *gen.Po0WatchReq) (*gen.ErrorResp, error) {
	err := po0Watcher.Configure(po0fw.WatchConfig{
		Config:  po0fw.Config{Token: in.GetToken(), Bases: in.GetApiBases(), Slot: in.GetSlot(), ReadBeforeWrite: in.GetReadBeforeWrite()},
		Enabled: in.GetEnabled(), AutoOnNetworkChange: in.GetAutoOnNetworkChange(), IntervalMinutes: in.GetIntervalMinutes(),
	})
	out := &gen.ErrorResp{}
	if err != nil {
		out.Error = To(err.Error())
	}
	return out, nil
}
