package vmess

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	cryptoTLS "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	mihomoTLS "github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
)

func TestParseOneRing(t *testing.T) {
	origin, cover, enabled, err := ParseOneRing("onering:origin.test:cover.test")
	if err != nil || !enabled || origin != "origin.test" || cover != "cover.test" {
		t.Fatalf("parse: %q %q %v %v", origin, cover, enabled, err)
	}
	if _, _, enabled, err := ParseOneRing("example.com"); enabled || err != nil {
		t.Fatalf("plain name: %v %v", enabled, err)
	}
	for _, name := range []string{"onering:", "onering:a", "onering:a:b:c", "onering:127.0.0.1:c.test", "onering:-bad:c.test", "onering:o.test:"} {
		if _, _, enabled, err := ParseOneRing(name); !enabled || err == nil {
			t.Errorf("accepted malformed name %q", name)
		}
	}
}

func TestOneRingClientHelloBytes(t *testing.T) {
	sink, _ := net.Pipe()
	defer sink.Close()
	config := &utls.Config{ServerName: "origin.test"}
	uconn, err := oneRingUConn(sink, config, "cover.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	raw := uconn.HandshakeState.Hello.Raw
	if len(raw) < 40 || raw[0] != 1 {
		t.Fatalf("invalid ClientHello: %x", raw)
	}
	body := raw[4:]
	pos := 34
	pos += 1 + int(body[pos])
	length := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	var ciphers []uint16
	for i := 0; i < length; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(body[pos+i:]))
	}
	if !reflect.DeepEqual(ciphers, []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8}) {
		t.Fatalf("cipher order: %x", ciphers)
	}
	pos += length
	pos += 1 + int(body[pos])
	end := pos + 2 + int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	exts := make(map[uint16][]byte)
	var order []uint16
	for pos < end {
		id := binary.BigEndian.Uint16(body[pos:])
		length := int(binary.BigEndian.Uint16(body[pos+2:]))
		exts[id] = body[pos+4 : pos+4+length]
		order = append(order, id)
		pos += 4 + length
	}
	if pos != len(body) || !reflect.DeepEqual(order, []uint16{0xff00, 0, 10, 11, 13, 43, 51, 16, 23, 35}) {
		t.Fatalf("extension order: %x", order)
	}
	for id, name := range map[uint16]string{0xff00: "cover.test", 0: "origin.test"} {
		want := make([]byte, 5+len(name))
		binary.BigEndian.PutUint16(want, uint16(3+len(name)))
		binary.BigEndian.PutUint16(want[3:], uint16(len(name)))
		copy(want[5:], name)
		if !bytes.Equal(exts[id], want) {
			t.Errorf("extension %x: got %x want %x", id, exts[id], want)
		}
	}
	if !bytes.Equal(exts[16], []byte("\x00\x09\x08http/1.1")) {
		t.Errorf("ALPN: %x", exts[16])
	}
	if !bytes.Equal(exts[10], []byte{0, 6, 0, 29, 0, 23, 0, 24}) {
		t.Errorf("groups: %x", exts[10])
	}
}

// oneRingTestServer serves TLS on 127.0.0.1 with a certificate valid for
// origin.test, so the OneRing handshake can verify a real DNS name.
func oneRingTestServer(t *testing.T) (addr string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "origin.test"},
		DNSNames:              []string{"origin.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				cryptoTLS.Server(conn, &cryptoTLS.Config{Certificates: []cryptoTLS.Certificate{{
					Certificate: [][]byte{der},
					PrivateKey:  key,
					Leaf:        leaf,
				}}}).Handshake()
			}()
		}
	}()
	return listener.Addr().String(), pool
}

func TestOneRingHandshakeEndToEnd(t *testing.T) {
	addr, pool := oneRingTestServer(t)
	handshake := func(config *utls.Config) error {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		uconn, err := oneRingUConn(conn, config, "cover.test")
		if err != nil {
			t.Fatalf("oneRingUConn: %v", err)
		}
		return uconn.HandshakeContext(context.Background())
	}
	if err := handshake(&utls.Config{ServerName: "origin.test", RootCAs: pool}); err != nil {
		t.Fatalf("trusted handshake failed: %v", err)
	}
	if err := handshake(&utls.Config{ServerName: "origin.test"}); err == nil {
		t.Fatal("untrusted certificate must fail verification")
	}
	if err := handshake(&utls.Config{ServerName: "other.test", RootCAs: pool}); err == nil {
		t.Fatal("wrong hostname must fail verification")
	}
	_ = mihomoTLS.VersionTLS13
}
