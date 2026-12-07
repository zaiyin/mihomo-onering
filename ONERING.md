# OneRing for mihomo

Port of the OneRing WebSocket SNI method (as in `xray-onering` and
`sing-box-onering`) to mihomo v1.19.34. Works on `vmess` and `vless`
outbounds with `network: ws` and `tls: true`.

## Configuration

```yaml
proxies:
  - name: onering
    type: vless            # or vmess
    server: cover.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: onering:origin.example.com:cover.example.com
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: /ws
```

- `server` = **cover** domain (the TCP dial destination).
- `servername` = `onering:<origin>:<cover>`: outer ClientHello SNI and
  certificate verification use **origin**; private extension `0xff00`
  (SNI-list format) carries the **cover**.
- WebSocket Host/authority defaults to **origin**; an explicit
  `ws-opts.headers.Host` wins.
- Fixed ClientHello: ciphers `1301 1303 1302 c02b c02f c030 cca8`, curves
  X25519/P-256/P-384, key share X25519, ALPN `http/1.1`, extension order
  `{0xff00, 0, 10, 11, 13, 43, 51, 16, 23, 35}`.
- `client-fingerprint` must be set (any value; the fingerprint profile is
  replaced by the fixed OneRing profile).
- Certificate verification stays ON against the origin name; do not set
  `skip-cert-verify: true`.
- Neither name is hidden; this is not ECH.
- Rejected combos: malformed names, non-DNS names (IPs), ECH via the
  config on the OneRing path, custom cipher suites/curve preferences,
  TLS versions outside 1.2/1.3.

## Files

- `transport/vmess/onering.go` — parser, validator, fixed ClientHello spec.
- `transport/vmess/websocket.go` — OneRing branch in `streamWebsocketConn`
  (TLS handshake + Host defaulting).
- `transport/vmess/onering_test.go` — parsing, ClientHello bytes,
  end-to-end handshake (trusted/untrusted/wrong-hostname).

## Build and verification

```sh
CGO_ENABLED=0 go build -tags with_gvisor -trimpath \
  -ldflags '-X "github.com/metacubex/mihomo/constant.Version=v1.19.34-onering.1" -s -w -checklinkname=0' \
  -o mihomo-onering-linux-amd64 ./
./mihomo-onering-linux-amd64 -v

go build ./transport/vmess/ && go vet ./transport/vmess/
go test ./transport/vmess/ -count=1
```

`-checklinkname=0` follows upstream build flags. Binary is 61 MB, static,
CGO disabled.

Not tested against a live CDN/server.
