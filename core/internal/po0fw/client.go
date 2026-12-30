// Package po0fw manages the physical uplink's IPv4 firewall whitelist.
package po0fw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/sagernet/sing/common/control"
)

const Auto = -1

var defaults = []string{"https://43.142.1.200/api/firewall", "https://124.221.69.228/api/firewall"}
var tokenPattern = regexp.MustCompile(`^pgnfw_[a-zA-Z0-9._~-]+$`)

type Config struct {
	Token           string
	Bases           []string
	Slot            int32
	ReadBeforeWrite bool
}

func Mask(token string) string {
	if !tokenPattern.MatchString(token) || len(token) <= 10 {
		return "pgnfw_..."
	}
	return token[:10] + "..."
}

func normalize(cfg Config) (Config, error) {
	cfg.Token = strings.TrimSpace(cfg.Token)
	if !tokenPattern.MatchString(cfg.Token) {
		return Config{}, errors.New("invalid po0 firewall token")
	}
	var bases []string
	for _, raw := range strings.FieldsFunc(strings.Join(cfg.Bases, " "), func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return Config{}, errors.New("invalid po0 API URL")
		}
		u.RawQuery, u.Fragment, u.RawPath, u.ForceQuery = "", "", "", false
		u.Path = strings.TrimRight(u.Path, "/")
		u.Path = strings.TrimRight(strings.TrimSuffix(u.Path, "/add"), "/")
		if i := strings.LastIndexByte(u.Path, '/'); i >= 0 && tokenPattern.MatchString(u.Path[i+1:]) {
			u.Path = strings.TrimRight(u.Path[:i], "/")
		}
		if strings.Contains(u.String(), "pgnfw_") {
			return Config{}, errors.New("unexpected token in po0 API URL")
		}
		if !slices.Contains(bases, u.String()) {
			bases = append(bases, u.String())
		}
	}
	if len(bases) == 0 {
		bases = defaults
	}
	cfg.Bases = bases
	return cfg, nil
}

func SameC24(a, b string) bool {
	parse := func(s string) netip.Addr {
		if strings.Contains(s, "/") {
			p, _ := netip.ParsePrefix(s)
			return p.Addr()
		}
		ip, _ := netip.ParseAddr(s)
		return ip
	}
	x, y := parse(a), parse(b)
	return x.Is4() && y.Is4() && netip.PrefixFrom(x, 24).Contains(y)
}

type Entry struct {
	IP   string `json:"ip"`
	Slot *int32 `json:"slot"`
}

func (e *Entry) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &e.IP)
	}
	type object Entry
	return json.Unmarshal(b, (*object)(e))
}

type Result struct {
	Enabled   *bool   `json:"enabled"`
	CurrentIP string  `json:"currentIp"`
	Limit     int32   `json:"limit"`
	Entries   []Entry `json:"whitelist"`
	Endpoint  string  `json:"-"`
	Conflict  bool    `json:"-"`
	Skipped   bool    `json:"-"`
}

func (r Result) Match(slot int32) (bool, *int32) {
	var matched bool
	var found *int32
	for _, e := range r.Entries {
		if !SameC24(r.CurrentIP, e.IP) {
			continue
		}
		matched, found = true, e.Slot
		if slot == Auto || (found != nil && *found == slot) {
			break
		}
	}
	return matched, found
}

type Client struct {
	http    *http.Client
	syncing chan struct{}
}

// Acquire a fresh physical interface for each connection. Reusing a socket
// across network changes would report the old uplink's IP.
func New(egress func() (control.Func, error)) *Client {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		bind, err := egress()
		if err != nil {
			return nil, err
		}
		if bind == nil {
			return nil, errors.New("physical interface unavailable")
		}
		d := net.Dialer{Control: bind}
		return d.DialContext(ctx, "tcp4", addr)
	}}
	return &Client{
		http: &http.Client{
			Transport: transport, Timeout: 1600 * time.Millisecond,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		syncing: make(chan struct{}, 1),
	}
}

func (c *Client) Status(ctx context.Context, cfg Config) (Result, error) {
	cfg, err := normalize(cfg)
	if err != nil {
		return Result{}, err
	}
	return c.request(ctx, cfg, false)
}

func (c *Client) Sync(ctx context.Context, cfg Config, force bool) (Result, error) {
	if cfg.Slot < Auto {
		return Result{}, errors.New("no po0 slot selected")
	}
	cfg, err := normalize(cfg)
	if err != nil {
		return Result{}, err
	}
	// Keep GET and its conditional POST together across the watcher and GUI calls.
	select {
	case c.syncing <- struct{}{}:
		defer func() { <-c.syncing }()
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	if cfg.ReadBeforeWrite && !force {
		r, err := c.request(ctx, cfg, false)
		if err != nil {
			return r, err
		}
		matched, slot := r.Match(cfg.Slot)
		if matched && (cfg.Slot == Auto || (slot != nil && *slot == cfg.Slot)) {
			r.Skipped = true
			return r, nil
		}
		// Prefer the server that just answered the read.
		if i := slices.Index(cfg.Bases, r.Endpoint); i > 0 {
			cfg.Bases = append(slices.Clone(cfg.Bases[i:]), cfg.Bases[:i]...)
		}
	}
	return c.request(ctx, cfg, true)
}

func (c *Client) request(ctx context.Context, cfg Config, write bool) (Result, error) {
	for i := 0; ; i++ {
		base := cfg.Bases[i%len(cfg.Bases)]
		method, target := "GET", base+"/"+cfg.Token
		if write {
			method, target = "POST", target+"/add"
			if cfg.Slot >= 0 {
				target += fmt.Sprintf("?slot=%d", cfg.Slot)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, target, nil)
		if err != nil {
			return Result{}, errors.New("invalid po0 request")
		}
		result, retry, err := c.attempt(req)
		result.Endpoint = base
		if !retry || i == 2 {
			if err != nil {
				detail := strings.ReplaceAll(err.Error(), cfg.Token, Mask(cfg.Token))
				err = fmt.Errorf("%.500s", strings.ToValidUTF8(detail, "�"))
			}
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(time.Duration(i+1) * 100 * time.Millisecond):
		}
	}
}

func (c *Client) attempt(req *http.Request) (Result, bool, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error includes the credential-bearing request path.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Result{}, true, err
	}
	defer resp.Body.Close()
	code := resp.StatusCode
	if code >= 300 && code < 400 {
		return Result{}, false, errors.New("po0 API redirect refused")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Result{}, code < 400 || code >= 500 || code == 429, err
	}
	var payload struct {
		Result
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	decodeErr := json.Unmarshal(b, &payload)
	r := payload.Result
	if code == 403 {
		r.Conflict = true
		return r, false, errors.New("slot conflict (403): this /24 may occupy another fixed slot. Check status and use that slot or release it first")
	}
	if code < 400 && r.Enabled != nil && !*r.Enabled {
		return r, false, errors.New("po0 firewall is disabled")
	}
	if code >= 400 || payload.Error != "" || decodeErr != nil || r.Enabled == nil {
		retry := code >= 500 || code == 429 || (code == 400 && !json.Valid(b))
		detail := payload.Error
		if detail == "" {
			detail = payload.Message
		}
		if detail == "" && code >= 400 {
			if !json.Valid(b) {
				detail = string(b)
			} else {
				_ = json.Unmarshal(b, &detail)
			}
		}
		if detail == "" {
			detail = "invalid firewall response"
		}
		detail = strings.Join(strings.Fields(detail), " ")
		return r, retry, fmt.Errorf("po0 HTTP %d: %s", code, detail)
	}
	return r, false, nil
}
