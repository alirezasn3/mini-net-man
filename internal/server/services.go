package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/alirezasn3/mini-net-man/internal/services"
)

// ownUnit is this program's own systemd unit.
const ownUnit = "mini-net-man.service"

func (s *Server) servicesList(w http.ResponseWriter, r *http.Request) {
	ok, why := s.svc.Available()
	if !ok {
		writeJSON(w, map[string]any{"available": false, "reason": why, "units": []services.Unit{}})
		return
	}
	units, err := s.svc.List()
	if err != nil {
		httpErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, map[string]any{"available": true, "units": orEmpty(units)})
}

func (s *Server) serviceName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if err := services.ValidName(name); err != nil {
		httpErr(w, http.StatusBadRequest, err)
		return "", false
	}
	if ok, why := s.svc.Available(); !ok {
		httpErr(w, http.StatusServiceUnavailable, errors.New(why))
		return "", false
	}
	return name, true
}

func (s *Server) serviceStatus(w http.ResponseWriter, r *http.Request) {
	name, ok := s.serviceName(w, r)
	if !ok {
		return
	}
	out, err := s.svc.Status(name)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, map[string]string{"status": out})
}

func (s *Server) serviceLogs(w http.ResponseWriter, r *http.Request) {
	name, ok := s.serviceName(w, r)
	if !ok {
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := s.svc.Logs(name, lines)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, map[string]string{"logs": out})
}

// serviceAction runs start, stop, restart, enable or disable. Actions that can
// cut the machine or this panel off need {"confirm": true}, so a script can't
// stumble into them any more than a click can.
func (s *Server) serviceAction(w http.ResponseWriter, r *http.Request) {
	name, ok := s.serviceName(w, r)
	if !ok {
		return
	}
	action := r.PathValue("action")
	if err := services.ValidAction(action); err != nil {
		httpErr(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Confirm bool `json:"confirm"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in)
	if why := services.Risk(name, action, ownUnit); why != "" && !in.Confirm {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": why, "needs_confirm": true})
		return
	}
	s.log.Info("service action", "user", userOf(r), "unit", name, "action", action, "ip", clientIP(r))
	if err := s.svc.Do(name, action); err != nil {
		httpErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
