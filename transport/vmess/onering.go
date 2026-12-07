package vmess

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	utls "github.com/metacubex/utls"
)

// OneRing WebSocket TLS method, ported from the original OneRing Xray build
// and the sing-box port. servername "onering:<origin>:<cover>" sends the
// origin as the outer ClientHello SNI and carries the cover name in private
// extension 0xff00 in SNI-list format. Certificate verification stays on and
// is done against the origin name by the normal uTLS path.

// ParseOneRing splits "onering:<origin>:<cover>". Names without the marker
// are reported as not enabled.
func ParseOneRing(name string) (origin, cover string, enabled bool, err error) {
	if !strings.HasPrefix(name, "onering:") {
		return "", "", false, nil
	}
	parts := strings.Split(name, ":")
	if len(parts) != 3 || !oneRingDomain(parts[1]) || !oneRingDomain(parts[2]) {
		return "", "", true, fmt.Errorf("OneRing requires onering:<origin DNS name>:<cover DNS name>")
	}
	return parts[1], parts[2], true, nil
}

func oneRingDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func oneRingValidateTLS(config *utls.Config) error {
	if len(config.EncryptedClientHelloConfigList) != 0 {
		return fmt.Errorf("OneRing cannot be combined with ECH")
	}
	if config.MinVersion != 0 && (config.MinVersion < utls.VersionTLS12 || config.MinVersion > utls.VersionTLS13) ||
		config.MaxVersion != 0 && (config.MaxVersion < utls.VersionTLS12 || config.MaxVersion > utls.VersionTLS13) {
		return fmt.Errorf("OneRing requires TLS 1.2 or TLS 1.3")
	}
	if config.MaxVersion != 0 && config.MinVersion > config.MaxVersion {
		return fmt.Errorf("OneRing TLS minimum exceeds maximum")
	}
	if len(config.CipherSuites) != 0 || len(config.CurvePreferences) != 0 {
		return fmt.Errorf("OneRing uses a fixed cipher and curve profile; remove custom cipher_suites and curve_preferences")
	}
	return nil
}

// oneRingSpec reproduces the fixed ClientHello recovered from the original
// upgradeTls at 0xfa95e0: the cover payload in extension 0xff00 precedes the
// origin SNI. Neither name is hidden; this is not ECH.
func oneRingSpec(origin, cover string, config *utls.Config) *utls.ClientHelloSpec {
	payload := make([]byte, 5+len(cover))
	binary.BigEndian.PutUint16(payload, uint16(3+len(cover)))
	payload[2] = 0 // host_name
	binary.BigEndian.PutUint16(payload[3:], uint16(len(cover)))
	copy(payload[5:], cover)
	versions := []uint16{utls.VersionTLS13, utls.VersionTLS12}
	minVersion, maxVersion := uint16(utls.VersionTLS12), uint16(utls.VersionTLS13)
	if config.MinVersion == utls.VersionTLS13 {
		minVersion = utls.VersionTLS13
		versions = []uint16{utls.VersionTLS13}
	}
	if config.MaxVersion == utls.VersionTLS12 {
		maxVersion = utls.VersionTLS12
		versions = []uint16{utls.VersionTLS12}
	}
	return &utls.ClientHelloSpec{
		TLSVersMin:         minVersion,
		TLSVersMax:         maxVersion,
		CipherSuites:       []uint16{0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xc030, 0xcca8},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.GenericExtension{Id: 0xff00, Data: payload},
			&utls.SNIExtension{ServerName: origin},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501}},
			&utls.SupportedVersionsExtension{Versions: versions},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.ExtendedMasterSecretExtension{},
			&utls.SessionTicketExtension{},
		},
	}
}

// oneRingUConn wraps a OneRing handshake on top of the given uTLS config;
// certificate verification and pinning callbacks stay untouched. The config
// ServerName must already be the origin name.
func oneRingUConn(conn net.Conn, config *utls.Config, cover string) (*utls.UConn, error) {
	if err := oneRingValidateTLS(config); err != nil {
		return nil, err
	}
	if !oneRingDomain(config.ServerName) || !oneRingDomain(cover) {
		return nil, fmt.Errorf("OneRing origin and cover must be DNS names")
	}
	config.NextProtos = []string{"http/1.1"}
	cn := utls.UClient(conn, config, utls.HelloCustom)
	if err := cn.ApplyPreset(oneRingSpec(config.ServerName, cover, config)); err != nil {
		return nil, fmt.Errorf("OneRing ClientHello: %w", err)
	}
	return cn, nil
}
