package services

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Systemd runs systemctl and journalctl.
type Systemd struct {
	// Self is this program's own unit. Stopping or restarting it kills the
	// request that asked, so those are queued instead of waited for.
	Self string

	// run executes a command and returns its output even when it fails: many
	// systemctl commands exit non-zero to report a state, not an error.
	run func(ctx context.Context, name string, args ...string) (string, error)
}

func NewSystemd(self string) *Systemd {
	return &Systemd{Self: self, run: execRun}
}

func execRun(ctx context.Context, name string, args ...string) (string, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (s *Systemd) Available() (bool, string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false, "systemctl was not found. This machine does not use systemd."
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false, "systemd is installed but not running as this machine's init system (a container, or another init such as OpenRC)."
	}
	return true, ""
}

func (s *Systemd) ctx(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func (s *Systemd) List() ([]Unit, error) {
	if ok, why := s.Available(); !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, why)
	}
	ctx, cancel := s.ctx(20 * time.Second)
	defer cancel()
	live, err := s.run(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return nil, fmt.Errorf("systemctl list-units: %v: %s", err, strings.TrimSpace(live))
	}
	// Unit files add the services that are installed but not loaded, and say
	// whether each starts at boot. Not fatal if it fails.
	files, _ := s.run(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain")
	units := merge(parseListUnits(live), parseUnitFiles(files))

	// Instances (wg-quick@wg0) have no unit file of their own; ask for those.
	var inst []string
	for i := range units {
		if units[i].Enabled == "" && strings.Contains(units[i].Name, "@") {
			inst = append(inst, units[i].Name)
		}
	}
	if len(inst) > 0 {
		out, _ := s.run(ctx, "systemctl", append([]string{"is-enabled", "--"}, inst...)...)
		states := strings.Fields(out)
		if len(states) == len(inst) {
			byName := map[string]string{}
			for i, n := range inst {
				byName[n] = states[i]
			}
			for i := range units {
				if st, ok := byName[units[i].Name]; ok {
					units[i].Enabled = st
				}
			}
		}
	}
	for i := range units {
		units[i] = decorate(units[i], s.Self)
	}
	return units, nil
}

func (s *Systemd) Status(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	ctx, cancel := s.ctx(10 * time.Second)
	defer cancel()
	out, err := s.run(ctx, "systemctl", "status", "--no-pager", "--lines=0", "--", name)
	// status exits 3 for a service that is not running; the text is still the answer.
	if strings.TrimSpace(out) == "" && err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (s *Systemd) Logs(name string, lines int) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	if lines <= 0 {
		lines = DefaultLogLines
	}
	if lines > MaxLogLines {
		lines = MaxLogLines
	}
	ctx, cancel := s.ctx(15 * time.Second)
	defer cancel()
	out, err := s.run(ctx, "journalctl", "-u", name, "-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso")
	if err != nil && strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("journalctl: %w", err)
	}
	return strings.TrimSpace(out), nil
}

func (s *Systemd) Do(name, action string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if err := ValidAction(action); err != nil {
		return err
	}
	args := []string{action}
	if name == s.Self && (action == "stop" || action == "restart") {
		args = append(args, "--no-block")
	}
	args = append(args, "--", name)
	ctx, cancel := s.ctx(60 * time.Second)
	defer cancel()
	out, err := s.run(ctx, "systemctl", args...)
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("systemctl %s %s: %s", action, name, msg)
	}
	return nil
}

// parseListUnits reads `systemctl list-units --plain --no-legend`:
// UNIT LOAD ACTIVE SUB DESCRIPTION, where the description has spaces.
func parseListUnits(out string) []Unit {
	var units []Unit
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimLeft(line, "●* \t"))
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		units = append(units, Unit{Name: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: strings.Join(f[4:], " ")})
	}
	return units
}

// parseUnitFiles reads `systemctl list-unit-files --plain --no-legend`:
// UNIT FILE, STATE and on newer systemd a PRESET column.
func parseUnitFiles(out string) map[string]string {
	files := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasSuffix(f[0], ".service") {
			files[f[0]] = f[1]
		}
	}
	return files
}

// merge combines what is loaded now with what is installed. Names systemd only
// knows as missing dependencies (load state not-found) are left out unless
// they failed.
func merge(live []Unit, files map[string]string) []Unit {
	seen := map[string]bool{}
	var out []Unit
	for _, u := range live {
		if u.Load == "not-found" && u.Active != "failed" {
			continue
		}
		seen[u.Name] = true
		u.Enabled = files[u.Name]
		out = append(out, u)
	}
	for name, state := range files {
		// Templates (foo@.service) are not services you can start.
		if seen[name] || strings.Contains(name, "@.") {
			continue
		}
		out = append(out, Unit{Name: name, Load: "", Active: "inactive", Sub: "dead", Enabled: state})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
