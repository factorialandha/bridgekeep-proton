// The mail-apps relay: lets phone and desktop mail apps on your home network
// use Bridge's IMAP and SMTP (docs/mail-apps.md).
//
//	bridgekeep-broker relay          run the relay (the mail-apps container)
//	bridgekeep-broker relay-cert     print the relay's certificate (PEM)
//	bridgekeep-broker relay-cert --fingerprint   print its SHA-256 fingerprint
//	bridgekeep-broker relay-cert --days-left     print whole days until it expires
//	bridgekeep-broker relay-health   exit 0 if every listener completes a TLS handshake
//
// Bridge accepts a password without TLS (it expects to sit on 127.0.0.1), so
// the network must never reach it directly. The relay listens with implicit
// TLS only (IMAPS and SMTPS style: TLS from the first byte), with its own
// certificate, and passes the decrypted stream to Bridge over the internal
// mail network. Nothing on the network side ever speaks plain text.
//
// Environment:
//
//	RELAY_DIR     where the key and certificate live (default /mail-apps, its own volume)
//	RELAY_NAMES   names and addresses for the certificate, comma separated
//	RELAY_ROUTES  listen=upstream pairs (default "1993=bridge:1143,1465=bridge:1025")
//	RELAY_ALLOW   source networks allowed in (default: private, link-local,
//	              shared/CGNAT and loopback ranges only)
//	RELAY_DENY    source networks refused even so (checked first): compose
//	              passes the published network's gateway, which every client
//	              looks like when Docker's userland proxy forwards, and
//	              Bridgekeep's own networks
//	RELAY_MAX     connections per listener (default 16)
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	certLife       = 825 * 24 * time.Hour // Apple's limit for a server certificate
	certRenewAhead = 30 * 24 * time.Hour
	handshakeLimit = 15 * time.Second
	dialLimit      = 10 * time.Second
	healthName     = "relay-health.invalid"
)

var defaultAllow = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // private
	"100.64.0.0/10",           // shared address space (CGNAT, Tailscale)
	"169.254.0.0/16",          // link-local
	"127.0.0.0/8",             // loopback
	"fc00::/7", "fe80::/10", "::1/128",
}

type route struct {
	listen   string
	upstream string
}

type relayConfig struct {
	dir    string
	names  []string
	routes []route
	allow  []*net.IPNet
	deny   []*net.IPNet
	max    int
}

func relayConfigFromEnv() (relayConfig, error) {
	c := relayConfig{dir: env("RELAY_DIR", "/mail-apps"), max: envInt("RELAY_MAX", 16)}
	c.names = splitList(os.Getenv("RELAY_NAMES"))
	for _, p := range splitList(env("RELAY_ROUTES", "1993=bridge:1143,1465=bridge:1025")) {
		l, u, ok := strings.Cut(p, "=")
		if !ok || l == "" || u == "" {
			return c, fmt.Errorf("RELAY_ROUTES: %q is not listen=upstream", p)
		}
		if !strings.Contains(l, ":") {
			l = ":" + l
		}
		c.routes = append(c.routes, route{listen: l, upstream: u})
	}
	allow := splitList(os.Getenv("RELAY_ALLOW"))
	if len(allow) == 0 {
		allow = defaultAllow
	}
	for _, a := range allow {
		_, n, err := net.ParseCIDR(a)
		if err != nil {
			return c, fmt.Errorf("RELAY_ALLOW: %q is not a network", a)
		}
		c.allow = append(c.allow, n)
	}
	for _, a := range splitList(os.Getenv("RELAY_DENY")) {
		_, n, err := net.ParseCIDR(a)
		if err != nil {
			return c, fmt.Errorf("RELAY_DENY: %q is not a network", a)
		}
		c.deny = append(c.deny, n)
	}
	if c.max < 1 {
		c.max = 1
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// --- the certificate ------------------------------------------------------

// cleanNames keeps names a certificate can carry: IP addresses and plain
// host names. Sorted, so the saved list compares the same every time.
func cleanNames(in []string) (dns []string, ips []net.IP, key string) {
	seen := map[string]bool{}
	var all []string
	for _, n := range in {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] || len(n) > 253 {
			continue
		}
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else if hostRE(n) {
			dns = append(dns, n)
		} else {
			continue
		}
		seen[n] = true
		all = append(all, n)
	}
	sort.Strings(all)
	return dns, ips, strings.Join(all, ",")
}

func hostRE(s string) bool {
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// loadOrMakeCert keeps the certificate until it nears its end or the names
// change, so mail apps that already trust it keep working.
func loadOrMakeCert(dir string, names []string) (tls.Certificate, error) {
	dns, ips, key := cleanNames(names)
	certPath, keyPath, namesPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "names")
	if saved, err := os.ReadFile(namesPath); err == nil && strings.TrimSpace(string(saved)) == key {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > certRenewAhead {
				c.Leaf = leaf
				return c, nil
			}
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	cn := "Bridgekeep mail"
	if len(dns) > 0 {
		cn = dns[0]
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Bridgekeep (self-signed)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeAtomic(namesPath, []byte(key+"\n"), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	log.Printf("made a new certificate for %s (SHA-256 %s); mail apps will ask you to trust it once", orNone(key), fingerprint(der))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

func orNone(s string) string {
	if s == "" {
		return "no names"
	}
	return s
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(mode); err == nil {
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp, path)
		}
		if err == nil {
			return nil
		}
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Close()
	_ = os.Remove(tmp)
	return errors.New("cannot set the mode of " + path)
}

// --- the relay ------------------------------------------------------------

type relay struct {
	log  quiet
	cfg  relayConfig
	tls  *tls.Config
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (r *relay) allowed(addr net.Addr) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range r.cfg.deny {
		if n.Contains(ip) {
			return false
		}
	}
	for _, n := range r.cfg.allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// quiet keeps a scan of the network from flooding the log: at most 20
// lines a minute, then one line saying how many were left out.
type quiet struct {
	mu      sync.Mutex
	start   time.Time
	n, held int
}

func (q *quiet) printf(format string, a ...any) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if now := time.Now(); now.Sub(q.start) > time.Minute {
		if q.held > 0 {
			log.Printf("(%d more like these in the last minute left out)", q.held)
		}
		q.start, q.n, q.held = now, 0, 0
	}
	if q.n >= 20 {
		q.held++
		return
	}
	q.n++
	log.Printf(format, a...)
}

// serve accepts on one listener until it is closed.
func (r *relay) serve(ln net.Listener, upstream string) {
	slots := make(chan struct{}, r.cfg.max)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !r.allowed(c.RemoteAddr()) {
			r.log.printf("refused %s: not a home-network address", c.RemoteAddr())
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			r.log.printf("refused %s: already %d connections on %s", c.RemoteAddr(), r.cfg.max, ln.Addr())
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			r.pipe(c, upstream)
		}()
	}
}

func (r *relay) pipe(raw net.Conn, upstream string) {
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(time.Minute)
	}
	c := tls.Server(raw, r.tls)
	_ = c.SetDeadline(time.Now().Add(handshakeLimit))
	if err := c.Handshake(); err != nil {
		// Usually a mail app that hasn't trusted the certificate yet, or one
		// set to STARTTLS or no encryption instead of SSL/TLS.
		r.log.printf("TLS handshake with %s failed: %v", raw.RemoteAddr(), err)
		return
	}
	_ = c.SetDeadline(time.Time{})
	if c.ConnectionState().ServerName == healthName {
		return // our own health check: the listener works, Bridge needn't hear of it
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialLimit)
	up, err := r.dial(ctx, "tcp", upstream)
	cancel()
	if err != nil {
		log.Printf("cannot reach Bridge at %s: %v", upstream, err)
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); _ = c.CloseWrite(); done <- struct{}{} }()
	<-done
	// One side finished: give the other a moment to drain, then end both.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func newRelay(cfg relayConfig) (*relay, error) {
	cert, err := loadOrMakeCert(cfg.dir, cfg.names)
	if err != nil {
		return nil, fmt.Errorf("certificate in %s: %w", cfg.dir, err)
	}
	d := &net.Dialer{KeepAlive: time.Minute}
	return &relay{
		cfg: cfg,
		tls: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
		dial: d.DialContext,
	}, nil
}

func relayMain(args []string) int {
	cfg, err := relayConfigFromEnv()
	if err != nil {
		log.Print(err)
		return 2
	}
	switch args[0] {
	case "relay-cert":
		b, err := os.ReadFile(filepath.Join(cfg.dir, "cert.pem"))
		if err != nil {
			log.Printf("no certificate yet: %v", err)
			return 1
		}
		if len(args) > 1 && (args[1] == "--fingerprint" || args[1] == "--days-left") {
			blk, _ := pem.Decode(b)
			if blk == nil || blk.Type != "CERTIFICATE" {
				log.Print("the saved certificate isn't PEM")
				return 1
			}
			if args[1] == "--fingerprint" {
				fmt.Println(fingerprint(blk.Bytes))
				return 0
			}
			leaf, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				log.Printf("the saved certificate doesn't parse: %v", err)
				return 1
			}
			fmt.Println(int(time.Until(leaf.NotAfter).Hours() / 24))
			return 0
		}
		_, _ = os.Stdout.Write(b)
		return 0
	case "relay-health":
		for _, rt := range cfg.routes {
			addr := rt.listen
			if strings.HasPrefix(addr, ":") {
				addr = "127.0.0.1" + addr
			}
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
				&tls.Config{InsecureSkipVerify: true, ServerName: healthName}) // #nosec G402 -- checks our own listener is up, sends nothing
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", addr, err)
				return 1
			}
			_ = c.Close()
		}
		return 0
	}
	r, err := newRelay(cfg)
	if err != nil {
		log.Print(err)
		return 1
	}
	var lns []net.Listener
	var wg sync.WaitGroup
	for _, rt := range cfg.routes {
		ln, err := net.Listen("tcp", rt.listen)
		if err != nil {
			log.Printf("cannot listen on %s: %v", rt.listen, err)
			return 1
		}
		lns = append(lns, ln)
		log.Printf("TLS on %s -> %s", rt.listen, rt.upstream)
		wg.Add(1)
		go func(ln net.Listener, up string) { defer wg.Done(); r.serve(ln, up) }(ln, rt.upstream)
	}
	log.Printf("certificate SHA-256 %s", fingerprint(r.tls.Certificates[0].Certificate[0]))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	for _, ln := range lns {
		_ = ln.Close()
	}
	return 0
}
