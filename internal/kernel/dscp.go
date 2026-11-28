package kernel

// The DSCP field is the upper six bits of the IPv4 TOS byte and sits in bits
// 11..6 of the first two bytes of an IPv6 header, between the version and the
// flow label; the two ECN bits next to it must stay as they are. Both are read
// and written as the header's first 16-bit word: the IPv4 checksum fix-up only
// works on whole, aligned words, and TOS is the low byte of that word.
func dscpLayout(v6 bool) (offset, size uint32, mask, keep []byte, shift uint) {
	if v6 {
		return 0, 2, []byte{0x0f, 0xc0}, []byte{0xf0, 0x3f}, 6
	}
	return 0, 2, []byte{0x00, 0xfc}, []byte{0xff, 0x03}, 2
}

func dscpBytes(v6 bool, dscp int) []byte {
	_, _, _, _, shift := dscpLayout(v6)
	n := uint16(dscp) << shift
	return []byte{byte(n >> 8), byte(n)}
}
