package svc

import (
	"strings"
	"testing"
)

func TestOpenBrowserAcceptsOnlyLoopbackGUIURLs(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	var opened []string
	prev := openBrowserFn
	openBrowserFn = func(rawURL string) error {
		opened = append(opened, rawURL)
		return nil
	}
	t.Cleanup(func() { openBrowserFn = prev })

	good := []string{
		"http://127.0.0.1:8080/",
		"http://127.0.0.1:54321/?token=" + secret,
		"http://127.0.0.1:1/?token=deadbeef",
		"http://127.0.0.1:65535/?token=ABCDEF01",
	}
	for _, u := range good {
		if err := OpenBrowser(u); err != nil {
			t.Errorf("OpenBrowser(%q) failed: %v", u, err)
		}
	}
	if len(opened) != len(good) {
		t.Fatalf("opened %d URLs, want %d", len(opened), len(good))
	}

	opened = nil
	bad := []string{
		"",
		"https://127.0.0.1:8080/",
		"file:///etc/passwd",
		"javascript:alert(1)",
		`\\evil.example\share\run.exe`,
		"cmd.exe",
		"http://example.com:8080/",
		"http://localhost:8080/",
		"http://[::1]:8080/",
		"http://127.0.0.1/",
		"http://127.0.0.1:0/",
		"http://127.0.0.1:65536/",
		"http://127.0.0.1:080/",
		"http://user@127.0.0.1:8080/",
		"http://127.0.0.1:8080/v1/status",
		"http://127.0.0.1:8080/?token=" + secret + "&extra=1",
		"http://127.0.0.1:8080/?token=not-hex",
		"http://127.0.0.1:8080/?token=",
		"http://127.0.0.1:8080/?other=" + secret,
		"http://127.0.0.1:8080/#frag",
		"http://127.0.0.1:8080/?token=" + secret + "\r\n",
		"http://127.0.0.1:8080/ ?token=" + secret,
		"http://127.0.0.1:8080\\?token=" + secret,
	}
	for _, u := range bad {
		err := OpenBrowser(u)
		if err == nil {
			t.Errorf("OpenBrowser(%q) succeeded, want error", u)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("OpenBrowser error leaked the token: %v", err)
		}
	}
	if len(opened) != 0 {
		t.Errorf("invalid URLs reached openBrowserFn: %v", opened)
	}
}
