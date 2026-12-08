package svc

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// openBrowserFn opens a validated loopback URL in the default browser.
// A test replaces it so unit tests do not start a real browser.
var openBrowserFn = openBrowser

// OpenBrowser opens rawURL in the user's default browser without invoking a
// shell. It accepts only loopback HTTP URLs of the form
// http://127.0.0.1:<port>/ or http://127.0.0.1:<port>/?token=<hex>, so the
// OS launcher can never be given a file path, command, or external URL.
// Returned errors never quote rawURL (rule C5: no tokens in logs or errors).
func OpenBrowser(rawURL string) error {
	if err := validateBrowserURL(rawURL); err != nil {
		return err
	}
	return openBrowserFn(rawURL)
}

// validateBrowserURL checks that rawURL is a clean loopback URL for
// tuntap-gui. Error messages deliberately omit rawURL so a token in the query
// never leaks into logs or error output.
func validateBrowserURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("the browser address is empty")
	}
	for i := 0; i < len(rawURL); i++ {
		b := rawURL[i]
		if b <= 0x20 || b >= 0x7f || b == '\\' {
			return errors.New("the browser address has a character that is not allowed")
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("the browser address cannot be parsed")
	}
	if u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return errors.New("the browser address must be an http address on 127.0.0.1")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host != "127.0.0.1" {
		return errors.New("the browser address must point to 127.0.0.1 with a port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return errors.New("the browser address has an invalid port")
	}
	if u.Path != "/" || u.RawPath != "" {
		return errors.New("the browser address must point to the root path")
	}
	if u.RawQuery != "" {
		tok, ok := strings.CutPrefix(u.RawQuery, "token=")
		if !ok || !isHexToken(tok) {
			return errors.New("the browser address has an invalid query")
		}
	}
	return nil
}

// isHexToken reports whether s is a non-empty hexadecimal token.
func isHexToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
