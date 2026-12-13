package services

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"ssh.service", "wg-quick@wg0.service", "systemd-networkd.service", `dev-disk-by\x2duuid.service`, "a.b_c:d.service"} {
		if err := ValidName(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ssh", "ssh.socket", "-h.service", "--version.service", "a b.service", "a;rm.service", "../x.service", "a/b.service", "$(x).service", ".service", "x.service\n"} {
		if err := ValidName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if ValidAction("reboot") == nil || ValidAction("mask") == nil {
		t.Error("an action the panel doesn't offer was accepted")
	}
	for _, a := range Actions {
		if err := ValidAction(a); err != nil {
			t.Error(err)
		}
	}
}

func TestParseListUnits(t *testing.T) {
	out := `ssh.service                loaded    active   running OpenBSD Secure Shell server
● hostapd.service          loaded    failed   failed  Access point and authentication server
wg-quick@wg0.service       loaded    active   exited  WireGuard via wg-quick(8) for wg0
display-manager.service    not-found inactive dead    display-manager.service
not-a-unit.timer           loaded    active   waiting Something
short.service loaded
`
	got := parseListUnits(out)
	if len(got) != 4 {
		t.Fatalf("got %d units: %+v", len(got), got)
	}
	if got[0].Name != "ssh.service" || got[0].Active != "active" || got[0].Sub != "running" || got[0].Description != "OpenBSD Secure Shell server" {
		t.Errorf("ssh: %+v", got[0])
	}
	if got[1].Name != "hostapd.service" || got[1].Active != "failed" {
		t.Errorf("failed unit with bullet: %+v", got[1])
	}
}

func TestParseUnitFilesAndMerge(t *testing.T) {
	files := parseUnitFiles(`ssh.service        enabled  enabled
cron.service       enabled  enabled
nginx.service      disabled enabled
getty@.service     enabled  enabled
systemd-fsck@.service static -
`)
	if files["ssh.service"] != "enabled" || files["nginx.service"] != "disabled" {
		t.Fatalf("files: %v", files)
	}
	live := parseListUnits(`ssh.service loaded active running SSH
ghost.service not-found inactive dead ghost.service
broken.service not-found failed failed broken.service
wg-quick@wg0.service loaded active exited WG
`)
	units := merge(live, files)
	byName := map[string]Unit{}
	for _, u := range units {
		byName[u.Name] = u
	}
	if byName["ssh.service"].Enabled != "enabled" || byName["ssh.service"].Active != "active" {
		t.Errorf("ssh: %+v", byName["ssh.service"])
	}
	if c := byName["cron.service"]; c.Active != "inactive" || c.Enabled != "enabled" {
		t.Errorf("installed but not loaded: %+v", c)
	}
	if _, ok := byName["ghost.service"]; ok {
		t.Error("a dependency that doesn't exist was listed")
	}
	if _, ok := byName["broken.service"]; !ok {
		t.Error("a failed unit was dropped")
	}
	for name := range byName {
		if strings.Contains(name, "@.") {
			t.Errorf("template %s listed", name)
		}
	}
	if _, ok := byName["wg-quick@wg0.service"]; !ok {
		t.Error("instance missing")
	}
}

func TestRisk(t *testing.T) {
	const self = "mini-net-man.service"
	cases := []struct {
		name, action string
		risky        bool
	}{
		{"ssh.service", "stop", true}, {"ssh.service", "disable", true}, {"ssh.service", "restart", false}, {"ssh.service", "start", false},
		{self, "stop", true}, {self, "restart", false}, {self, "disable", true},
		{"systemd-networkd.service", "restart", true}, {"NetworkManager.service", "stop", true},
		{"wg-quick@wg0.service", "restart", true}, {"wg-quick@wg0.service", "enable", false},
		{"nginx.service", "stop", false}, {"cron.service", "disable", false},
	}
	for _, c := range cases {
		if got := Risk(c.name, c.action, self) != ""; got != c.risky {
			t.Errorf("Risk(%s, %s) risky = %v, want %v", c.name, c.action, got, c.risky)
		}
	}
	u := decorate(Unit{Name: "wg-quick@wg0.service"}, self)
	if !u.Network || u.Risk == "" || len(u.RiskActions) == 0 {
		t.Errorf("decorate: %+v", u)
	}
}

type call struct {
	name string
	args []string
}

func fake(out map[string]string, fail map[string]bool) (*Systemd, *[]call) {
	var calls []call
	s := &Systemd{Self: "mini-net-man.service", run: func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, call{name, args})
		key := name + " " + args[0]
		var err error
		if fail[key] {
			err = errors.New("exit status 3")
		}
		return out[key], err
	}}
	return s, &calls
}

func TestDoArguments(t *testing.T) {
	s, calls := fake(nil, nil)
	if err := s.Do("nginx.service", "restart"); err != nil {
		t.Fatal(err)
	}
	if err := s.Do("mini-net-man.service", "restart"); err != nil {
		t.Fatal(err)
	}
	if err := s.Do("mini-net-man.service", "enable"); err != nil {
		t.Fatal(err)
	}
	want := []call{
		{"systemctl", []string{"restart", "--", "nginx.service"}},
		{"systemctl", []string{"restart", "--no-block", "--", "mini-net-man.service"}},
		{"systemctl", []string{"enable", "--", "mini-net-man.service"}},
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Errorf("calls:\n got %v\nwant %v", *calls, want)
	}
	n := len(*calls)
	for _, bad := range [][2]string{{"--now.service", "start"}, {"x.service", "reboot"}, {"a b.service", "stop"}} {
		if s.Do(bad[0], bad[1]) == nil {
			t.Errorf("Do(%q, %q) was accepted", bad[0], bad[1])
		}
	}
	if len(*calls) != n {
		t.Error("an invalid request reached systemctl")
	}

	s, _ = fake(map[string]string{"systemctl stop": "Failed to stop x.service: Unit x.service not loaded."}, map[string]bool{"systemctl stop": true})
	if err := s.Do("x.service", "stop"); err == nil || !strings.Contains(err.Error(), "not loaded") {
		t.Errorf("systemctl's message was lost: %v", err)
	}
}

func TestStatusAndLogs(t *testing.T) {
	s, calls := fake(map[string]string{
		"systemctl status": "● x.service - X\n   Active: inactive (dead)\n",
		"journalctl -u":    "2026-01-01T00:00:00+0000 host x[1]: hello\n",
	}, map[string]bool{"systemctl status": true}) // status exits 3 for a stopped service
	out, err := s.Status("x.service")
	if err != nil || !strings.Contains(out, "inactive") {
		t.Errorf("status: %q %v", out, err)
	}
	logs, err := s.Logs("x.service", 5000)
	if err != nil || !strings.Contains(logs, "hello") {
		t.Errorf("logs: %q %v", logs, err)
	}
	last := (*calls)[len(*calls)-1]
	if !reflect.DeepEqual(last.args[:4], []string{"-u", "x.service", "-n", "1000"}) {
		t.Errorf("line count not capped: %v", last.args)
	}
	if _, err := s.Logs("--follow.service", 10); err == nil {
		t.Error("bad name accepted")
	}
}

func TestMockActions(t *testing.T) {
	m := NewMock()
	state := func(name string) Unit {
		us, _ := m.List()
		for _, u := range us {
			if u.Name == name {
				return u
			}
		}
		t.Fatalf("%s missing", name)
		return Unit{}
	}
	if state("dnsmasq.service").Active != "inactive" {
		t.Fatal("seed changed")
	}
	_ = m.Do("dnsmasq.service", "start")
	_ = m.Do("dnsmasq.service", "enable")
	if u := state("dnsmasq.service"); u.Active != "active" || u.Enabled != "enabled" {
		t.Errorf("after start+enable: %+v", u)
	}
	_ = m.Do("dnsmasq.service", "stop")
	if state("dnsmasq.service").Active != "inactive" {
		t.Error("stop")
	}
	if m.Do("nope.service", "start") == nil {
		t.Error("unknown unit accepted")
	}
}
