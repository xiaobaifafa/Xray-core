package splitanytls

import (
	"context"
	"encoding/json"
	stdnet "net"
	"strconv"
	"time"

	"github.com/xiaobaifafa/split-anytls/client"
	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	xreality "github.com/xtls/xray-core/transport/internet/reality"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type Config struct {
	PeerA       string          `json:"peer_a"`
	PeerB       string          `json:"peer_b"`
	SNI         string          `json:"sni"`
	PSK         string          `json:"psk"`
	Fingerprint string          `json:"fingerprint"`
	Insecure    bool            `json:"insecure"`
	Policy      json.RawMessage `json:"policy,omitempty"`
}

type Handler struct {
	client *client.SplitClient
}

func buildPeerEndpoint(id client.PeerID, pol protocol.PeerPolicy, fallbackAddr, fallbackSNI, fallbackFP string, fallbackInsecure bool) client.PeerEndpoint {
	addr := pol.Addr
	if addr == "" {
		addr = fallbackAddr
	}
	mode := pol.NormalizedSecurityMode()
	ep := client.PeerEndpoint{
		ID:           id,
		Addr:         addr,
		SecurityMode: mode,
	}
	if mode == "reality" {
		ep.ServerNames = pol.Reality.ServerNames
		if len(ep.ServerNames) == 0 && fallbackSNI != "" {
			ep.ServerName = fallbackSNI
		}
		ep.PublicKey = pol.Reality.PublicKey
		ep.ShortIDs = pol.Reality.ShortIDs
		ep.Fingerprint = pol.Reality.Fingerprint
	} else {
		ep.ServerName = pol.TLS.ServerName
		if ep.ServerName == "" {
			ep.ServerName = fallbackSNI
		}
		ep.Fingerprint = pol.TLS.Fingerprint
		if pol.TLS.Insecure != nil {
			ep.TLSInsecure = pol.TLS.Insecure
		} else {
			v := fallbackInsecure
			ep.TLSInsecure = &v
		}
	}
	if ep.Fingerprint == "" {
		ep.Fingerprint = fallbackFP
	}
	return ep
}

func dialXrayReality(ctx context.Context, ep client.PeerEndpoint, fingerprint string, _ bool) (stdnet.Conn, error) {
	pubKey, err := protocol.DecodeRealityKey(ep.PublicKey)
	if err != nil {
		return nil, errors.New("invalid reality public_key").Base(err)
	}
	sid, err := protocol.ParseShortIDHex(ep.ShortID)
	if err != nil {
		return nil, errors.New("invalid reality short_id").Base(err)
	}
	host, portStr, err := stdnet.SplitHostPort(ep.Addr)
	if err != nil {
		return nil, errors.New("invalid reality peer addr").Base(err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, errors.New("invalid reality peer port")
	}
	dest := net.TCPDestination(net.ParseAddress(host), net.Port(portNum))

	dialer := &stdnet.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", ep.Addr)
	if err != nil {
		return nil, err
	}
	rCfg := &xreality.Config{
		ServerName:  ep.ServerName,
		Fingerprint: fingerprint,
		PublicKey:   pubKey,
		ShortId:     sid[:],
	}
	rConn, err := xreality.UClient(rawConn, rCfg, ctx, dest)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return rConn, nil
}

func New(ctx context.Context, raw *wrapperspb.BytesValue) (*Handler, error) {
	var cfg Config
	if err := json.Unmarshal(raw.GetValue(), &cfg); err != nil {
		return nil, errors.New("invalid split-anytls config").Base(err)
	}
	if cfg.PSK == "" {
		return nil, errors.New("split-anytls requires psk")
	}
	pol, err := protocol.MergeSplitPolicyJSON(cfg.Policy, nil)
	if err != nil {
		return nil, errors.New("invalid split-anytls policy").Base(err)
	}
	fp := cfg.Fingerprint
	if fp == "" {
		fp = "chrome"
	}

	epA := buildPeerEndpoint(client.PeerA, pol.Peers.PeerA, cfg.PeerA, cfg.SNI, fp, cfg.Insecure)
	epB := buildPeerEndpoint(client.PeerB, pol.Peers.PeerB, cfg.PeerB, cfg.SNI, fp, cfg.Insecure)
	if epA.Addr == "" || epB.Addr == "" {
		return nil, errors.New("split-anytls requires both peer_a and peer_b addresses")
	}
	pol.Peers.PeerA.Addr = epA.Addr
	pol.Peers.PeerB.Addr = epB.Addr
	if err := pol.ValidateClient(); err != nil {
		return nil, errors.New("invalid split-anytls client policy").Base(err)
	}

	sc, err := client.NewSplitClient(client.ClientConfig{
		PSK:         []byte(cfg.PSK),
		PeerA:       epA,
		PeerB:       epB,
		Fingerprint: fp,
		TLSInsecure: cfg.Insecure,
		Policy:      pol,
		PeerDialer:  dialXrayReality,
	})
	if err != nil {
		return nil, errors.New("failed to init split-anytls client").Base(err)
	}
	return &Handler{client: sc}, nil
}

func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return errors.New("target not specified")
	}
	outbound := outbounds[len(outbounds)-1]
	if outbound == nil || !outbound.Target.IsValid() {
		return errors.New("target not specified")
	}
	dest := outbound.Target

	var netType uint8
	switch dest.Network {
	case net.Network_TCP:
		netType = protocol.NetTCP
	case net.Network_UDP:
		netType = protocol.NetUDP
	default:
		return errors.New("unsupported network: ", dest.Network)
	}

	stream, _, _, err := h.client.DialStream(ctx, netType, dest.Address.String(), uint16(dest.Port))
	if err != nil {
		return errors.New("failed to dial split-anytls stream").Base(err)
	}
	defer stream.Close()

	requestDone := func() error {
		defer stream.CloseWrite()
		return buf.Copy(link.Reader, buf.NewWriter(stream))
	}
	responseDone := func() error {
		defer common.Close(link.Writer)
		return buf.Copy(buf.NewReader(stream), link.Writer)
	}
	return task.Run(ctx, requestDone, responseDone)
}

func (h *Handler) Close() error {
	if h.client != nil {
		h.client.Close()
	}
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*wrapperspb.BytesValue))
	}))
}
