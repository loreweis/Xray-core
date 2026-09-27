package websocket

import (
	"context"
	_ "embed"
	"encoding/base64"
	"io"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type oneringConfig struct {
	realDomain string
	bugDomain  string
}

func parseOnering(input string) *oneringConfig {
	if input == "" {
		return nil
	}
	str := strings.TrimSpace(input)
	if strings.HasPrefix(str, "onering:") {
		str = strings.TrimPrefix(str, "onering:")
	}
	if strings.Contains(str, ":") {
		parts := strings.Split(str, ":")
		if len(parts) >= 2 {
			real := strings.TrimSpace(parts[0])
			bug := strings.TrimSpace(parts[1])
			if real != "" && bug != "" {
				isPort := true
				for _, c := range bug {
					if c < '0' || c > '9' {
						isPort = false
						break
					}
				}
				if !isPort {
					return &oneringConfig{
						realDomain: real,
						bugDomain:  bug,
					}
				}
			}
		}
	}
	return nil
}

// upgradeTls implements the exact raw uTLS ClientHello handshake from dharak36 onering
func upgradeTls(realDomain string, bugDomain string, pconn net.Conn, ctx context.Context) (net.Conn, error) {
	tlsConfig := &utls.Config{
		ServerName:         realDomain,
		InsecureSkipVerify: true,
	}
	cn := utls.UClient(pconn, tlsConfig, utls.HelloCustom)

	// Build custom raw SNI payload for bug domain
	bugBytes := []byte(bugDomain)
	bugLen := len(bugBytes)
	buf := make([]byte, bugLen+5)
	buf[0] = byte((bugLen + 3) >> 8)
	buf[1] = byte(bugLen + 3)
	buf[2] = 0 // host_name type
	buf[3] = byte(bugLen >> 8)
	buf[4] = byte(bugLen)
	copy(buf[5:], bugBytes)

	spec := &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		Extensions: []utls.TLSExtension{
			&utls.GenericExtension{
				Id:   0xff00,
				Data: buf,
			},
			&utls.SNIExtension{ServerName: realDomain},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519},
			}},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.ExtendedMasterSecretExtension{},
			&utls.SessionTicketExtension{},
		},
	}
	if err := cn.ApplyPreset(spec); err != nil {
		return nil, err
	}
	if err := cn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return cn, nil
}

// Dial dials a WebSocket connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)
	var conn net.Conn
	if streamSettings.ProtocolSettings.(*Config).Ed > 0 {
		ctx, cancel := context.WithCancel(ctx)
		conn = &delayDialConn{
			dialed:         make(chan bool, 1),
			cancel:         cancel,
			ctx:            ctx,
			dest:           dest,
			streamSettings: streamSettings,
		}
	} else {
		var err error
		if conn, err = dialWebSocket(ctx, dest, streamSettings, nil); err != nil {
			return nil, errors.New("failed to dial WebSocket").Base(err)
		}
	}
	return stat.Connection(conn), nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}

func dialWebSocket(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
	wsSettings := streamSettings.ProtocolSettings.(*Config)
	tConfig := tls.ConfigFromStreamSettings(streamSettings)

	var oneringCfg *oneringConfig
	if tConfig != nil && tConfig.ServerName != "" {
		oneringCfg = parseOnering(tConfig.ServerName)
	}
	if oneringCfg == nil && wsSettings.Host != "" {
		oneringCfg = parseOnering(wsSettings.Host)
	}
	if oneringCfg == nil && dest.Address != nil {
		oneringCfg = parseOnering(dest.Address.String())
	}

	// Override destination if Onering is enabled
	actualDest := dest
	if oneringCfg != nil {
		actualDest = net.Destination{
			Network: dest.Network,
			Address: net.ParseAddress(oneringCfg.bugDomain),
			Port:    dest.Port,
		}
	}

	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			var conn net.Conn
			var err error
			if streamSettings.FinalMask != nil {
				conn, err = streamSettings.FinalMask.DialTCP(ctx, actualDest)
			} else {
				conn, err = internet.DialSystem(ctx, actualDest, streamSettings.SocketSettings)
			}
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			return conn, err
		},
		ReadBufferSize:   4 * 1024,
		WriteBufferSize:  4 * 1024,
		HandshakeTimeout: time.Second * 8,
	}

	protocol := "ws"

	if tConfig != nil {
		protocol = "wss"
		tlsConfig := tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))
		if oneringCfg != nil {
			tlsConfig.ServerName = oneringCfg.bugDomain
			tlsConfig.InsecureSkipVerify = true
		}
		dialer.TLSClientConfig = tlsConfig

		dialer.NetDialTLSContext = func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			var pconn net.Conn
			var err error
			if streamSettings.FinalMask != nil {
				pconn, err = streamSettings.FinalMask.DialTCP(dialCtx, actualDest)
			} else {
				pconn, err = internet.DialSystem(dialCtx, actualDest, streamSettings.SocketSettings)
			}
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}

			if oneringCfg != nil {
				return upgradeTls(oneringCfg.realDomain, oneringCfg.bugDomain, pconn, dialCtx)
			}

			fp := tConfig.Fingerprint
			if fingerprint := tls.GetFingerprint(fp); fingerprint != nil {
				cn := tls.UClient(pconn, tlsConfig, fingerprint).(*tls.UConn)
				if err := cn.WebsocketHandshakeContext(dialCtx); err != nil {
					errors.LogErrorInner(dialCtx, err, "failed to dial to "+addr)
					return nil, err
				}
				if !tlsConfig.InsecureSkipVerify {
					if err := cn.VerifyHostname(tlsConfig.ServerName); err != nil {
						errors.LogErrorInner(dialCtx, err, "failed to dial to "+addr)
						return nil, err
					}
				}
				return cn, nil
			}

			return tls.Client(pconn, tlsConfig), nil
		}
	}

	if browser_dialer.HasBrowserDialer() {
		host := wsSettings.Host
		if oneringCfg != nil {
			host = oneringCfg.realDomain
		} else if host == "" && tConfig != nil && tConfig.ServerName != "" {
			host = tConfig.ServerName
		}
		if host == "" {
			host = actualDest.Address.String()
		}
		if !(protocol == "ws" && actualDest.Port == 80) && !(protocol == "wss" && actualDest.Port == 443) {
			host += ":" + actualDest.Port.String()
		}
		uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

		conn, err := browser_dialer.DialWS(uri, ed)
		if err != nil {
			return nil, err
		}

		return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
	}

	host := actualDest.Address.String()
	if !(protocol == "ws" && actualDest.Port == 80) && !(protocol == "wss" && actualDest.Port == 443) {
		host += ":" + actualDest.Port.String()
	}
	uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

	header := wsSettings.GetRequestHeader()
	if oneringCfg != nil {
		header.Set("Host", oneringCfg.realDomain)
	} else {
		header.Set("Host", wsSettings.Host)
		if header.Get("Host") == "" && tConfig != nil {
			header.Set("Host", tConfig.ServerName)
		}
		if header.Get("Host") == "" {
			header.Set("Host", dest.Address.String())
		}
	}
	if ed != nil {
		header.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(ed))
	}

	conn, resp, err := dialer.DialContext(ctx, uri, header)
	if err != nil {
		var reason string
		if resp != nil {
			reason = resp.Status
		}
		return nil, errors.New("failed to dial to (", uri, "): ", reason).Base(err)
	}

	return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
}

type delayDialConn struct {
	net.Conn
	closed         bool
	dialed         chan bool
	cancel         context.CancelFunc
	ctx            context.Context
	dest           net.Destination
	streamSettings *internet.MemoryStreamConfig
}

// LocalAddr returns nil until the deferred WebSocket dial has completed.
// Without this method, Go promotes LocalAddr from the embedded net.Conn; the
// embedded interface is nil before the first Write, so the promoted call panics.
func (d *delayDialConn) LocalAddr() net.Addr {
	if d.Conn == nil {
		return nil
	}
	return d.Conn.LocalAddr()
}

// RemoteAddr returns nil until the deferred WebSocket dial has completed.
// See LocalAddr for why an explicit method is required here.
func (d *delayDialConn) RemoteAddr() net.Addr {
	if d.Conn == nil {
		return nil
	}
	return d.Conn.RemoteAddr()
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	if d.closed {
		return 0, io.ErrClosedPipe
	}
	if d.Conn == nil {
		ed := b
		if len(ed) > int(d.streamSettings.ProtocolSettings.(*Config).Ed) {
			ed = nil
		}
		var err error
		if d.Conn, err = dialWebSocket(d.ctx, d.dest, d.streamSettings, ed); err != nil {
			d.Close()
			return 0, errors.New("failed to dial WebSocket").Base(err)
		}
		d.dialed <- true
		if ed != nil {
			return len(ed), nil
		}
	}
	return d.Conn.Write(b)
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	if d.closed {
		return 0, io.ErrClosedPipe
	}
	if d.Conn == nil {
		select {
		case <-d.ctx.Done():
			return 0, io.ErrUnexpectedEOF
		case <-d.dialed:
		}
	}
	return d.Conn.Read(b)
}

func (d *delayDialConn) Close() error {
	d.closed = true
	d.cancel()
	if d.Conn == nil {
		return nil
	}
	return d.Conn.Close()
}
