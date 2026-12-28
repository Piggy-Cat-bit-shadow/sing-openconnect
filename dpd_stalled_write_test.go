package openconnect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type stalledTLSPair struct {
	client    *tls.Conn
	server    *tls.Conn
	clientRaw net.Conn
	serverRaw net.Conn
}

func (p *stalledTLSPair) close() {
	if p.clientRaw != nil {
		_ = p.clientRaw.Close()
	}
	if p.serverRaw != nil {
		_ = p.serverRaw.Close()
	}
}

func newTestTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"gateway.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func newStalledTLSPair(t *testing.T) *stalledTLSPair {
	t.Helper()
	certificate := newTestTLSCertificate(t)
	clientRaw, serverRaw := net.Pipe()
	client := tls.Client(clientRaw, &tls.Config{InsecureSkipVerify: true})
	server := tls.Server(serverRaw, &tls.Config{Certificates: []tls.Certificate{certificate}})
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		t.Fatal(err)
	}
	select {
	case err := <-serverDone:
		if err != nil {
			_ = clientRaw.Close()
			_ = serverRaw.Close()
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		t.Fatal("timed out waiting for test TLS server handshake")
	}
	return &stalledTLSPair{client: client, server: server, clientRaw: clientRaw, serverRaw: serverRaw}
}

func requireStallTimeout(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("stalled write reported no error")
	}
	timeout, loaded := E.Cast[E.TimeoutError](err)
	if !loaded || !timeout.Timeout() {
		t.Fatalf("stalled write error = %v, want a timeout", err)
	}
}

// With a peer that stops reading, the DPD keepalive write would block forever.
// The received-packet write deadline must turn that write into a timeout which
// terminates the CSTP session instead of hanging behind the stalled write.
func TestCSTPDPDStalledWriteTimeoutTerminates(t *testing.T) {
	const dpd = 100 * time.Millisecond
	pair := newStalledTLSPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	output := &sessionOutput{
		publisher: newTunnelPublisher(ClientOptions{}),
		incoming:  make(chan *buf.Buffer, 1),
	}
	session := &anyConnectCSTPSession{
		ctx:       ctx,
		cancel:    cancel,
		output:    output,
		state:     &anyConnectSessionState{},
		transport: &cstpConnectedTransport{connection: pair.client, reader: bufio.NewReader(pair.client)},
		keepalive: newCSTPKeepaliveState(dpd, 0, 0, cstpRekeyNone),
		done:      make(chan error, 1),
	}
	defer func() {
		pair.close()
		_ = session.Close()
	}()
	if err := session.Start(); err != nil {
		t.Fatalf("start stalled CSTP session: %v", err)
	}
	select {
	case err := <-session.Done():
		requireStallTimeout(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("CSTP session did not terminate after its DPD stalled-write deadline")
	}
	if err := session.Close(); err != nil {
		t.Fatalf("close terminated CSTP session: %v", err)
	}
}

type stalledGPSTDialer struct {
	connection net.Conn
}

func (d *stalledGPSTDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.connection, nil
}

func (d *stalledGPSTDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("stalledGPSTDialer does not listen for packets")
}

// The fake peer completes TLS and GPST START_TUNNEL, then stops reading so the
// first DPD keepalive write stalls. The write deadline set from markReceived
// must cause the GPST session to terminate at the timeout.
func TestGPSTDPDStalledWriteTimeoutTerminates(t *testing.T) {
	const dpd = 100 * time.Millisecond
	clientRaw, serverRaw := net.Pipe()
	pair := &stalledTLSPair{
		server:    tls.Server(serverRaw, &tls.Config{Certificates: []tls.Certificate{newTestTLSCertificate(t)}}),
		clientRaw: clientRaw,
		serverRaw: serverRaw,
	}
	serverResult := make(chan error, 1)
	go func() {
		if err := pair.server.Handshake(); err != nil {
			serverResult <- err
			return
		}
		request := make([]byte, 0, 256)
		chunk := make([]byte, 256)
		for !bytes.Contains(request, []byte("\r\n\r\n")) {
			n, err := pair.server.Read(chunk)
			if err != nil {
				serverResult <- err
				return
			}
			request = append(request, chunk[:n]...)
			if len(request) > 4096 {
				serverResult <- errors.New("GPST test request is too large")
				return
			}
		}
		if !bytes.HasPrefix(request, []byte("GET /gpst")) {
			serverResult <- errors.New("unexpected GPST test request")
			return
		}
		if _, err := pair.server.Write(gpstStartMarker[:]); err != nil {
			serverResult <- err
			return
		}
		serverResult <- nil
		// Intentionally never read again: the next client write must block.
	}()
	gateway, err := url.Parse("https://gateway.example:443")
	if err != nil {
		t.Fatal(err)
	}
	network := &clientNetwork{
		dialer:    &stalledGPSTDialer{connection: clientRaw},
		tlsConfig: &tls.Config{InsecureSkipVerify: true},
	}
	channel, err := newGPSTChannel(context.Background(), gpstChannelConfig{
		Network:    network,
		Snapshot:   gpSessionSnapshot{serverURL: gateway},
		TunnelPath: "/gpst",
		MTU:        1500,
		DPD:        dpd,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		pair.close()
		_ = channel.Close()
	}()
	if err = channel.Start(); err != nil {
		t.Fatalf("start stalled GPST session: %v", err)
	}
	select {
	case err = <-serverResult:
		if err != nil {
			t.Fatalf("GPST test peer failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for GPST test peer to send START_TUNNEL")
	}
	select {
	case err = <-channel.Done():
		requireStallTimeout(t, err)
	case <-time.After(8 * time.Second):
		// crypto/tls Close tries to send a close_notify alert with its own
		// five-second deadline when the peer has stopped reading. Allow that
		// bounded TLS teardown in addition to the DPD write deadline.
		t.Fatal("GPST session did not terminate after its DPD stalled-write deadline")
	}
}
