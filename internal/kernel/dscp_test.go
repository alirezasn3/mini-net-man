package kernel

import (
	"bytes"
	"testing"
)

// The bit layout is the part that is easy to get wrong, so check it against the
// header formats: IPv4 TOS is DSCP<<2|ECN, IPv6 starts 4 bits version, 8 bits
// traffic class (DSCP<<2|ECN), 20 bits flow label.
func TestDSCPBytes(t *testing.T) {
	cases := []struct {
		v6   bool
		dscp int
		want []byte
	}{
		{false, 10, []byte{0x00, 0x28}},
		{false, 63, []byte{0x00, 0xfc}},
		{true, 10, []byte{0x02, 0x80}},
		{true, 63, []byte{0x0f, 0xc0}},
	}
	for _, c := range cases {
		if got := dscpBytes(c.v6, c.dscp); !bytes.Equal(got, c.want) {
			t.Errorf("dscpBytes(v6=%v, %d) = %x, want %x", c.v6, c.dscp, got, c.want)
		}
	}
	// The mask keeping the other bits must be the complement of the DSCP bits.
	for _, v6 := range []bool{false, true} {
		_, size, mask, keep, _ := dscpLayout(v6)
		for i := 0; i < int(size); i++ {
			if mask[i]&keep[i] != 0 || mask[i]|keep[i] != 0xff {
				t.Errorf("v6=%v: mask %x and keep %x aren't complements", v6, mask, keep)
			}
		}
	}
}
