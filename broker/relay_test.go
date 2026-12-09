package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// upstream is a stand-in for Bridge: greets, then echoes lines back.
func upstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, "* OK stand-in\r\n")
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					_, _ = io.WriteString(c, "echo "+sc.Text()+"\r\n")
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func startRelay(t *testing.T, allow []string, max int, deny ...string) (addr string, r *relay) {
	t.Helper()
	cfg := relayConfig{dir: t.TempDir(), names: []string{"mail.local", "192.168.1.20"}, max: max}
	for _, a := range allow {
		_, n, _ := net.ParseCIDR(a)
		cfg.allow = append(cfg.allow, n)
	}
	for _, a := range deny {
		_, n, _ := net.ParseCIDR(a)
		cfg.deny = append(cfg.deny, n)
	}
	r, err := newRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.serve(ln, upstream(t))
	return ln.Addr().String(), r
}

func TestRelayForwardsOverTLS(t *testing.T) {
	addr, r := startRelay(t, defaultAllow, 4)
	pool := x509.NewCertPool()
	pool.AddCert(r.tls.Certificates[0].Leaf)
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: "mail.local"})
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "* OK") {
		t.Fatalf("greeting %q", l)
	}
	_, _ = io.WriteString(c, "a1 NOOP\r\n")
	if l, _ := br.ReadString('\n'); l != "echo a1 NOOP\r\n" {
		t.Fatalf("echo %q", l)
	}
	// The certificate also names the IP address.
	if err := r.tls.Certificates[0].Leaf.VerifyHostname("192.168.1.20"); err != nil {
		t.Fatal(err)
	}
}

func TestRelayNeverSpeaksPlainText(t *testing.T) {
	addr, _ := startRelay(t, defaultAllow, 4)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "a1 LOGIN user pass\r\n")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	if strings.Contains(string(b), "OK") || strings.Contains(string(b), "echo") {
		t.Fatalf("plain text reached the upstream: %q", b)
	}
}

func TestRelayRefusesOtherNetworks(t *testing.T) {
	addr, _ := startRelay(t, []string{"10.0.0.0/8"}, 4)
	_, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		t.Fatal("a connection from outside RELAY_ALLOW was served")
	}
}

func TestRelayDenyWinsOverAllow(t *testing.T) {
	addr, _ := startRelay(t, defaultAllow, 4, "127.0.0.1/32")
	if c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}); err == nil {
		c.Close()
		t.Fatal("a connection from a RELAY_DENY address was served")
	}
}

func TestRelayConnectionCap(t *testing.T) {
	addr, _ := startRelay(t, defaultAllow, 1)
	first, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	time.Sleep(100 * time.Millisecond)
	if c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}); err == nil {
		c.Close()
		t.Fatal("a second connection was served over the cap of 1")
	}
}

func TestCertKeptUntilNamesChange(t *testing.T) {
	dir := t.TempDir()
	a, err := loadOrMakeCert(dir, []string{"b.local", "a.local"})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "key.pem")); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode().Perm())
	}
	b, _ := loadOrMakeCert(dir, []string{"a.local", "b.local", "A.LOCAL"})
	if fingerprint(a.Certificate[0]) != fingerprint(b.Certificate[0]) {
		t.Fatal("same names (other order and case) made a new certificate")
	}
	c, _ := loadOrMakeCert(dir, []string{"a.local", "c.local"})
	if fingerprint(a.Certificate[0]) == fingerprint(c.Certificate[0]) {
		t.Fatal("new names kept the old certificate")
	}
	if _, _, key := cleanNames([]string{"bad name", "-x.local", "ok.local", "10.0.0.1"}); key != "10.0.0.1,ok.local" {
		t.Fatalf("cleanNames kept %q", key)
	}
}

// --- /app-password ---------------------------------------------------------

func appPassBroker(t *testing.T, on bool) (*broker, string) {
	t.Helper()
	dir := t.TempDir()
	b := newBroker(config{credDir: dir, peers: map[int]bool{10003: true}, appPass: on})
	return b, dir
}

func revealAs(b *broker, uid int, method string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/app-password", strings.NewReader("{}"))
	req = req.WithContext(context.WithValue(req.Context(), peerKey{}, uid))
	w := httptest.NewRecorder()
	b.routes().ServeHTTP(w, req)
	return w
}

func TestAppPassword(t *testing.T) {
	b, dir := appPassBroker(t, true)
	if w := revealAs(b, 10003, http.MethodPost); w.Code != http.StatusNotFound {
		t.Fatalf("no credential: %d", w.Code)
	}
	_ = os.WriteFile(filepath.Join(dir, "bridge_username"), []byte("me@example.org"), 0o440)
	_ = os.WriteFile(filepath.Join(dir, "bridge_password"), []byte("GEN-pw_123\n"), 0o440)
	if w := revealAs(b, 999, http.MethodPost); w.Code != http.StatusForbidden {
		t.Fatalf("other peer: %d", w.Code)
	}
	if w := revealAs(b, 10003, http.MethodGet); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
	w := revealAs(b, 10003, http.MethodPost)
	var got map[string]string
	_ = json.NewDecoder(w.Body).Decode(&got)
	if w.Code != 200 || got["password"] != "GEN-pw_123" || got["username"] != "me@example.org" {
		t.Fatalf("reveal: %d %v", w.Code, got)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("no Cache-Control: no-store")
	}
	for i := 1; i < revealsPerHour; i++ {
		revealAs(b, 10003, http.MethodPost)
	}
	if w := revealAs(b, 10003, http.MethodPost); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d", w.Code)
	}
}

func TestAppPasswordOffByDefault(t *testing.T) {
	b, dir := appPassBroker(t, false)
	_ = os.WriteFile(filepath.Join(dir, "bridge_username"), []byte("me@example.org"), 0o440)
	_ = os.WriteFile(filepath.Join(dir, "bridge_password"), []byte("GEN-pw_123"), 0o440)
	w := revealAs(b, 10003, http.MethodPost)
	if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "GEN") {
		t.Fatalf("off: %d %s", w.Code, w.Body.String())
	}
}

func TestAppPasswordNoSymlink(t *testing.T) {
	b, dir := appPassBroker(t, true)
	other := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(other, []byte("elsewhere"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "bridge_username"), []byte("me@example.org"), 0o440)
	_ = os.Symlink(other, filepath.Join(dir, "bridge_password"))
	if w := revealAs(b, 10003, http.MethodPost); w.Code != http.StatusNotFound {
		t.Fatalf("followed a link: %d", w.Code)
	}
}
