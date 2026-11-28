package model

import "testing"

func TestSetDSCPValidation(t *testing.T) {
	ok := FWRule{ID: "a", Chain: ChainMangleIn, Action: ActionSetDSCP, Src: "10.0.0.2", SetDSCP: 10}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	for name, r := range map[string]FWRule{
		"wrong chain":    {Chain: ChainForward, Action: ActionSetDSCP, SetDSCP: 10},
		"too big":        {Chain: ChainMangleOut, Action: ActionSetDSCP, SetDSCP: 64},
		"negative":       {Chain: ChainMangleOut, Action: ActionSetDSCP, SetDSCP: -1},
		"match too big":  {Chain: ChainInput, Action: "accept", DSCP: 64},
		"match negative": {Chain: ChainInput, Action: "accept", DSCP: -1},
		"mangle chain":   {Chain: ChainMangle, Action: ActionSetDSCP, SetDSCP: 1},
	} {
		if r.ID == "" {
			r.ID = "x"
		}
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m := FWRule{ID: "m", Chain: ChainInput, Action: "accept", DSCP: 63}
	if err := m.Validate(); err != nil {
		t.Errorf("dscp match rejected: %v", err)
	}
	clear := FWRule{ID: "c", Chain: ChainMangleOut, Action: ActionSetDSCP, SetDSCP: 0}
	if err := clear.Validate(); err != nil {
		t.Errorf("clearing dscp rejected: %v", err)
	}
}
