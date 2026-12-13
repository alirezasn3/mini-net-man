package services

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mock is an in-memory Manager with a few services, so the page can be tried
// on any OS. Actions change state the way systemd would.
type Mock struct {
	mu    sync.Mutex
	self  string
	units map[string]*Unit
	logs  map[string][]string
}

func NewMock() *Mock {
	m := &Mock{self: "mini-net-man.service", units: map[string]*Unit{}, logs: map[string][]string{}}
	for _, u := range []Unit{
		{Name: "mini-net-man.service", Description: "mini-net-man network manager", Active: "active", Sub: "running", Enabled: "enabled"},
		{Name: "ssh.service", Description: "OpenBSD Secure Shell server", Active: "active", Sub: "running", Enabled: "enabled"},
		{Name: "systemd-networkd.service", Description: "Network Configuration", Active: "active", Sub: "running", Enabled: "enabled"},
		{Name: "systemd-resolved.service", Description: "Network Name Resolution", Active: "active", Sub: "running", Enabled: "enabled"},
		{Name: "wg-quick@wg0.service", Description: "WireGuard via wg-quick(8) for wg0", Active: "active", Sub: "exited", Enabled: "enabled"},
		{Name: "hostapd.service", Description: "Access point and authentication server for Wi-Fi", Active: "failed", Sub: "failed", Enabled: "enabled"},
		{Name: "dnsmasq.service", Description: "dnsmasq - A lightweight DHCP and caching DNS server", Active: "inactive", Sub: "dead", Enabled: "disabled"},
		{Name: "cron.service", Description: "Regular background program processing daemon", Active: "active", Sub: "running", Enabled: "enabled"},
		{Name: "nginx.service", Description: "A high performance web server and a reverse proxy server", Active: "active", Sub: "running", Enabled: "enabled"},
		{Name: "apparmor.service", Description: "Load AppArmor profiles", Active: "active", Sub: "exited", Enabled: "enabled"},
	} {
		u := u
		u.Load = "loaded"
		m.units[u.Name] = &u
		m.log(u.Name, "Started "+u.Description+".")
	}
	m.log("hostapd.service", "hostapd[812]: nl80211: Could not configure driver mode", "systemd[1]: hostapd.service: Failed with result 'exit-code'.")
	return m
}

func (m *Mock) log(name string, lines ...string) {
	for _, l := range lines {
		m.logs[name] = append(m.logs[name], fmt.Sprintf("%s mock %s", time.Now().Format("2006-01-02T15:04:05-0700"), l))
	}
}

func (m *Mock) Available() (bool, string) { return true, "" }

func (m *Mock) List() ([]Unit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Unit, 0, len(m.units))
	for _, u := range m.units {
		out = append(out, decorate(*u, m.self))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Mock) Status(name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.units[name]
	if !ok {
		return "", fmt.Errorf("Unit %s could not be found.", name)
	}
	return fmt.Sprintf("● %s - %s\n     Loaded: %s (/lib/systemd/system/%s; %s)\n     Active: %s (%s)", u.Name, u.Description, u.Load, u.Name, u.Enabled, u.Active, u.Sub), nil
}

func (m *Mock) Logs(name string, lines int) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.units[name]; !ok {
		return "", fmt.Errorf("no such service %s", name)
	}
	l := m.logs[name]
	if lines > 0 && len(l) > lines {
		l = l[len(l)-lines:]
	}
	if len(l) == 0 {
		return "-- No entries --", nil
	}
	return strings.Join(l, "\n"), nil
}

func (m *Mock) Do(name, action string) error {
	if err := ValidAction(action); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.units[name]
	if !ok {
		return fmt.Errorf("Failed to %s %s: Unit %s not found.", action, name, name)
	}
	switch action {
	case "start", "restart":
		u.Active, u.Sub = "active", "running"
	case "stop":
		u.Active, u.Sub = "inactive", "dead"
	case "enable":
		u.Enabled = "enabled"
	case "disable":
		u.Enabled = "disabled"
	}
	m.log(name, "systemd[1]: "+action+" requested")
	return nil
}
