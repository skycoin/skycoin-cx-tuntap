package svc

import (
	"context"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestWhatTheExampleThatDecidesAccepts: decide.cx decides on a phone from
// the first start, so what it lets through is what the apps of the phone
// have. The questions are lines as tuntap writes them (docs/BUILD.md).
func TestWhatTheExampleThatDecidesAccepts(t *testing.T) {
	cx := realCX(t)
	questions := []struct{ protocol, port, answer string }{
		{"icmp", "0", "accept"},
		{"udp", "53", "accept"},
		{"tcp", "53", "accept"},
		{"tcp", "80", "accept"},
		{"tcp", "443", "accept"},
		{"tcp", "5228", "accept"}, // the push messages of Google
		{"udp", "5228", "block"},
		{"tcp", "5222", "block"},
		{"tcp", "52280", "block"},
		{"tcp", "8080", "block"},
	}
	var input strings.Builder
	var want []string
	for i, q := range questions {
		number := string(rune('0' + i))
		// The port of the phone is one that is accepted at the other end:
		// it must not count.
		input.WriteString("ask " + number + " out " + q.protocol +
			" 10.10.0.2 443 192.0.2.7 " + q.port + "\n")
		want = append(want, "@tuntap answer "+number+" "+q.answer)
	}
	want = append(want, "decided of 10 connections")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cx, filepath.Join("testdata", "decide.cx"))
	cmd.Stdin = strings.NewReader(input.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("decide.cx: %v\n%s", err, out)
	}
	got := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r\n", "\n")), "\n")
	if !slices.Equal(got, want) {
		t.Errorf("decide.cx answered\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
