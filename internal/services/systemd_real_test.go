package services

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Runs against the machine's real systemd, and is skipped where there is none
// (a laptop, most CI). To run it in a container with systemd as PID 1:
//
//	go test -c -o /tmp/services.test ./internal/services && run /tmp/services.test -test.run Real -test.v inside it
func TestRealSystemd(t *testing.T) {
	s := NewSystemd("mini-net-man.service")
	if ok, why := s.Available(); !ok {
		t.Skip(why)
	}
	units, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(units) == 0 {
		t.Fatal("no services listed")
	}
	byName := map[string]Unit{}
	for _, u := range units {
		if err := ValidName(u.Name); err != nil {
			t.Errorf("listed a name the API would refuse: %v", err)
		}
		if u.Active == "" || u.Sub == "" {
			t.Errorf("incomplete unit %+v", u)
		}
		byName[u.Name] = u
	}
	t.Logf("%d services; sample: %+v", len(units), units[0])
	j, ok := byName["systemd-journald.service"]
	if !ok || j.Active != "active" || j.Enabled == "" {
		t.Errorf("systemd-journald: %+v", j)
	}
	if st, err := s.Status("systemd-journald.service"); err != nil || !strings.Contains(st, "journald") {
		t.Errorf("status: %q %v", st, err)
	}
	if _, err := s.Status("definitely-not-here.service"); err != nil {
		t.Logf("status of a missing unit: %v", err)
	}

	// A throwaway service to start and stop.
	if out, err := exec.Command("systemd-run", "--unit=mnm-services-test", "--remain-after-exit", "sleep", "300").CombinedOutput(); err != nil {
		t.Skipf("systemd-run: %v: %s", err, out)
	}
	defer func() { _ = exec.Command("systemctl", "stop", "mnm-services-test.service").Run() }()
	// A transient unit disappears from the list once it has stopped, so
	// "not listed" counts as stopped.
	state := func() Unit {
		us, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			if u.Name == "mnm-services-test.service" {
				return u
			}
		}
		return Unit{Name: "mnm-services-test.service", Active: "gone"}
	}
	if u := state(); u.Active != "active" {
		t.Fatalf("before: %+v", u)
	}
	if err := s.Do("mnm-services-test.service", "stop"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for state().Active == "active" && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if u := state(); u.Active == "active" {
		t.Errorf("stop did nothing: %+v", u)
	}
	if err := s.Do("mnm-services-test.service", "enable"); err == nil {
		t.Log("enable of a transient unit unexpectedly worked")
	} else {
		t.Logf("enable error is readable: %v", err)
	}
	if logs, err := s.Logs("systemd-journald.service", 5); err != nil {
		t.Errorf("logs: %v", err)
	} else {
		t.Logf("logs: %q", logs)
	}
}
