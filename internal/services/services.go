// Package services lists and controls systemd services. It talks to systemctl
// and journalctl rather than D-Bus, behind a small interface so the panel can
// be developed against Mock on any OS.
package services

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Unit is one service as the panel shows it.
type Unit struct {
	Name        string   `json:"name"` // "ssh.service"
	Description string   `json:"description"`
	Load        string   `json:"load"`    // loaded, masked, ... ("" when not loaded)
	Active      string   `json:"active"`  // active, inactive, failed, activating, deactivating
	Sub         string   `json:"sub"`     // running, exited, dead, failed, ...
	Enabled     string   `json:"enabled"` // enabled, disabled, static, masked, ... or "" if unknown
	Network     bool     `json:"network,omitempty"`
	Risk        string   `json:"risk,omitempty"`         // what can go wrong, shown before a risky action
	RiskActions []string `json:"risk_actions,omitempty"` // the actions that ask for confirmation
}

// Manager is what the panel needs from the init system.
type Manager interface {
	// Available says whether services can be managed here, and if not why.
	Available() (bool, string)
	List() ([]Unit, error)
	// Status is the text of `systemctl status`; Logs the last lines of the journal.
	Status(name string) (string, error)
	Logs(name string, lines int) (string, error)
	// Do runs one of Actions on the unit.
	Do(name, action string) error
}

// Actions the panel can run.
var Actions = []string{"start", "stop", "restart", "enable", "disable"}

const (
	DefaultLogLines = 100
	MaxLogLines     = 1000
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,200}\.service$`)

// ValidName accepts only service unit names. The name ends up on a command
// line, so it can never start with "-" or hold anything but unit-name characters.
func ValidName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%q is not a service name", name)
	}
	return nil
}

func ValidAction(action string) error {
	for _, a := range Actions {
		if a == action {
			return nil
		}
	}
	return fmt.Errorf("unknown action %q", action)
}

// ErrUnavailable is returned when the machine has no systemd to talk to.
var ErrUnavailable = errors.New("systemd is not available on this machine")

type riskRule struct {
	why     string
	actions []string
}

var (
	stopLike      = []string{"stop", "disable"}
	stopOrRestart = []string{"stop", "restart", "disable"}
)

// risk returns what can go wrong with a unit and which actions it applies to.
// self is this panel's own unit, whose restart is fine (the panel comes back)
// but whose stop ends the session you are using.
func risk(name, self string) (riskRule, bool) {
	switch {
	case name == self:
		return riskRule{"This is the panel itself. Stopping or disabling it ends this session and nothing brings it back until you start it from a shell.", stopLike}, true
	case name == "ssh.service" || name == "sshd.service":
		return riskRule{"This is how you log in to the machine. Stopping or disabling it means no new SSH sessions, and if the panel is not reachable either you are locked out.", stopLike}, true
	case name == "systemd-networkd.service" || name == "NetworkManager.service" || name == "networking.service":
		return riskRule{"This configures the machine's network. Stopping or restarting it can drop addresses and routes, including the one this panel is reached through.", stopOrRestart}, true
	case strings.HasPrefix(name, "wg-quick@"):
		return riskRule{"This brings a WireGuard tunnel up and down. If this panel or your SSH session goes through that tunnel you will lose it.", stopOrRestart}, true
	case name == "systemd-resolved.service":
		return riskRule{"This answers the machine's DNS lookups. Stopping or restarting it breaks name resolution until it is back.", stopOrRestart}, true
	}
	return riskRule{}, false
}

// Risk returns the warning for running action on name, or "" when it is safe
// to run without asking.
func Risk(name, action, self string) string {
	r, ok := risk(name, self)
	if !ok {
		return ""
	}
	for _, a := range r.actions {
		if a == action {
			return r.why
		}
	}
	return ""
}

// IsNetwork marks services that belong to networking, which the panel lists first.
func IsNetwork(name string) bool {
	switch {
	case strings.HasPrefix(name, "wg-quick@"), strings.HasPrefix(name, "wpa_supplicant"), strings.HasPrefix(name, "hostapd"),
		strings.HasPrefix(name, "dnsmasq"), strings.HasPrefix(name, "openvpn"), strings.HasPrefix(name, "ppp"):
		return true
	}
	switch name {
	case "systemd-networkd.service", "systemd-resolved.service", "NetworkManager.service", "networking.service",
		"ModemManager.service", "isc-dhcp-server.service", "bind9.service", "named.service", "unbound.service",
		"nftables.service", "ufw.service", "firewalld.service", "mini-net-man.service":
		return true
	}
	return false
}

// decorate fills the fields the manager doesn't get from systemd.
func decorate(u Unit, self string) Unit {
	u.Network = IsNetwork(u.Name)
	if r, ok := risk(u.Name, self); ok {
		u.Risk, u.RiskActions = r.why, r.actions
	}
	return u
}
