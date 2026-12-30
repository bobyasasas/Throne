package po0fw

import (
	"context"
	"log"
	"sync"
	"time"

	"ThroneCore/internal/netmon"
	"github.com/sagernet/sing/common/control"
)

type WatchConfig struct {
	Config
	Enabled, AutoOnNetworkChange bool
	IntervalMinutes              int32
}

type Watcher struct {
	client           *Client
	mu               sync.Mutex
	cancel           context.CancelFunc
	done             chan struct{}
	register         func(func()) func()
	minute, debounce time.Duration
}

func NewWatcher(client *Client) *Watcher {
	return &Watcher{
		client: client, minute: time.Minute, debounce: 2500 * time.Millisecond,
		register: func(notify func()) func() {
			if m := netmon.Monitor(); m != nil {
				cb := m.RegisterCallback(func(*control.Interface, int) { notify() })
				return func() { m.UnregisterCallback(cb) }
			}
			return func() {}
		},
	}
}

func (w *Watcher) Stop() { _ = w.Configure(WatchConfig{}) }

func (w *Watcher) Configure(cfg WatchConfig) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
		<-w.done
		w.cancel = nil
	}
	if !cfg.Enabled || cfg.Slot < Auto {
		return nil
	}
	normalized, err := normalize(cfg.Config)
	if err != nil {
		return err
	}
	if cfg.IntervalMinutes == 0 {
		cfg.IntervalMinutes = 10
	}
	interval := time.Duration(max(1, min(cfg.IntervalMinutes, 1440))) * w.minute
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	w.cancel, w.done = cancel, done
	changes := make(chan struct{}, 1)
	unregister := func() {}
	if cfg.AutoOnNetworkChange {
		unregister = w.register(func() {
			select {
			case changes <- struct{}{}:
			default:
			}
		})
	}
	go func() {
		defer close(done)
		defer unregister()
		tick := time.NewTicker(interval)
		defer tick.Stop()
		timer := time.NewTimer(w.debounce)
		timer.Stop()
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-changes:
				timer.Reset(w.debounce)
				continue
			case <-timer.C:
			case <-tick.C:
				timer.Stop()
			}
			call, stop := context.WithTimeout(ctx, 6*time.Second)
			r, err := w.client.Sync(call, normalized, false)
			stop()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				log.Printf("[po0] %s slot=%d: %.300s", Mask(normalized.Token), cfg.Slot, err)
				continue
			}
			log.Printf("[po0] %s slot=%d synced (skipped write=%t)", Mask(normalized.Token), cfg.Slot, r.Skipped)
		}
	}()
	return nil
}
