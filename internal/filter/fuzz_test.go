package filter

import (
	"errors"
	"testing"
)

// FuzzParse gives the parser whatever the source of fuzzing makes of the
// seed packets: bytes changed, cut off and added. Parse must not panic,
// whatever comes, and must give one of its three errors or a packet that
// is sound (playbook, M3: "A fuzz test of the parser runs for 10 minutes
// without a crash"; section 8.2: "The parser was fuzzed and never reads
// outside the packet").
//
//	go test -fuzz=FuzzParse -fuzztime=10m ./internal/filter
//
// Without -fuzz, as tools/check runs it, the seed packets alone are
// checked.
func FuzzParse(f *testing.F) {
	for _, pkt := range seedPackets() {
		f.Add(pkt)
		for cut := range pkt {
			f.Add(pkt[:cut])
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var p Packet
		err := p.Parse(data)
		switch {
		case err == nil:
		case errors.Is(err, ErrNotIP), errors.Is(err, ErrTruncated),
			errors.Is(err, ErrMalformed):
			return
		default:
			t.Fatalf("Parse gave another error than its three: %v", err)
		}
		if !sound(data, &p) {
			t.Fatalf("Parse read this of a packet, which cannot be:\n%x\n%+v",
				data, p)
		}
	})
}
