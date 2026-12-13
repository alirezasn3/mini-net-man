package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alirezasn3/mini-net-man/internal/engine"
	"github.com/alirezasn3/mini-net-man/internal/kernel"
)

func TestServicesAPI(t *testing.T) {
	cfg, _ := engine.DefaultConfig("correct horse")
	cfg.Web.AllowedIPs = []string{"127.0.0.1"}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := engine.New(kernel.NewMock(), cfg, filepath.Join(t.TempDir(), "config.yaml"), quiet)
	ts := httptest.NewServer(New(eng, nil, "", true, "test", quiet).Handler())
	defer ts.Close()

	do := func(method, p, body, auth string, cookies []*http.Cookie) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, ts.URL+p, rd)
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/login", strings.NewReader(`{"username":"admin","password":"correct horse"}`))
	req.Header.Set("Content-Type", "application/json")
	res, _ := http.DefaultClient.Do(req)
	ck := res.Cookies()

	type unit struct {
		Name, Active, Enabled string
		Network               bool
	}
	list := func() map[string]unit {
		t.Helper()
		code, out := do("GET", "/api/services", "", "", ck)
		var got struct {
			Available bool
			Units     []unit
		}
		if code != 200 || json.Unmarshal([]byte(out), &got) != nil || !got.Available {
			t.Fatalf("list: %d %s", code, out)
		}
		m := map[string]unit{}
		for _, u := range got.Units {
			m[u.Name] = u
		}
		return m
	}

	if u := list()["dnsmasq.service"]; u.Active != "inactive" || !u.Network {
		t.Fatalf("dnsmasq: %+v", u)
	}
	if code, out := do("POST", "/api/services/dnsmasq.service/start", "", "", ck); code != 200 {
		t.Fatalf("start: %d %s", code, out)
	}
	if list()["dnsmasq.service"].Active != "active" {
		t.Error("start did nothing")
	}
	if code, out := do("GET", "/api/services/hostapd.service/logs?lines=5", "", "", ck); code != 200 || !strings.Contains(out, "nl80211") {
		t.Errorf("logs: %d %s", code, out)
	}
	if code, out := do("GET", "/api/services/ssh.service/status", "", "", ck); code != 200 || !strings.Contains(out, "OpenBSD") {
		t.Errorf("status: %d %s", code, out)
	}

	// Risky actions need an explicit confirmation, whatever the client.
	code, out := do("POST", "/api/services/ssh.service/stop", "", "", ck)
	if code != 409 || !strings.Contains(out, "needs_confirm") {
		t.Errorf("stop ssh without confirm: %d %s", code, out)
	}
	if list()["ssh.service"].Active != "active" {
		t.Error("ssh stopped without confirmation")
	}
	if code, out := do("POST", "/api/services/ssh.service/stop", `{"confirm":true}`, "", ck); code != 200 {
		t.Errorf("stop ssh with confirm: %d %s", code, out)
	}
	if code, _ := do("POST", "/api/services/ssh.service/restart", "", "", ck); code != 200 {
		t.Errorf("restart ssh needs no confirmation: %d", code)
	}
	if code, _ := do("POST", "/api/services/mini-net-man.service/restart", "", "", ck); code != 200 {
		t.Errorf("restarting the panel needs no confirmation: %d", code)
	}
	if code, _ := do("POST", "/api/services/mini-net-man.service/stop", "", "", ck); code != 409 {
		t.Errorf("stopping the panel without confirm: %d", code)
	}

	// Bad input never reaches the manager.
	for _, p := range []string{"/api/services/x.socket/start", "/api/services/--version.service/start", "/api/services/ssh.service/reboot", "/api/services/nope.service/start"} {
		if code, _ := do("POST", p, "", "", ck); code != 400 {
			t.Errorf("POST %s: %d, want 400", p, code)
		}
	}
	if code, _ := do("GET", "/api/services/a%20b.service/logs", "", "", ck); code != 400 {
		t.Errorf("logs with a bad name: %d", code)
	}

	// Tokens may look but not touch.
	token := func(body string) string {
		_, out := do("POST", "/api/tokens", body, "", ck)
		var got struct{ Token string }
		_ = json.Unmarshal([]byte(out), &got)
		return "Bearer " + got.Token
	}
	full := token(`{"name":"full","password":"correct horse"}`)
	ro := token(`{"name":"ro","read_only":true,"password":"correct horse"}`)
	for _, tok := range []string{full, ro} {
		if code, _ := do("GET", "/api/services", "", tok, nil); code != 200 {
			t.Errorf("token can't list: %d", code)
		}
		if code, out := do("POST", "/api/services/cron.service/stop", "", tok, nil); code != 403 {
			t.Errorf("token controlled a service: %d %s", code, out)
		}
	}
	if list()["cron.service"].Active != "active" {
		t.Error("a token stopped cron")
	}
	if code, _ := do("GET", "/api/services", "", "", nil); code != 401 {
		t.Errorf("not logged in: %d", code)
	}
}
