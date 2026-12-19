package splitanytls

import (
"context"
"encoding/json"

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
"google.golang.org/protobuf/types/known/wrapperspb"
)

type Config struct {
PeerA       string `json:"peer_a"`
PeerB       string `json:"peer_b"`
SNI         string `json:"sni"`
PSK         string `json:"psk"`
Fingerprint string `json:"fingerprint"`
Insecure    bool   `json:"insecure"`
}

type Handler struct {
client *client.SplitClient
}

func New(ctx context.Context, raw *wrapperspb.BytesValue) (*Handler, error) {
var cfg Config
if err := json.Unmarshal(raw.GetValue(), &cfg); err != nil {
return nil, errors.New("invalid split-anytls config").Base(err)
}
if cfg.PeerA == "" || cfg.PeerB == "" || cfg.PSK == "" {
return nil, errors.New("split-anytls requires peer_a, peer_b, and psk")
}
fp := cfg.Fingerprint
if fp == "" {
fp = "chrome"
}
sc, err := client.NewSplitClient(client.ClientConfig{
PSK: []byte(cfg.PSK),
PeerA: client.PeerEndpoint{
ID:         client.PeerA,
Addr:       cfg.PeerA,
ServerName: cfg.SNI,
},
PeerB: client.PeerEndpoint{
ID:         client.PeerB,
Addr:       cfg.PeerB,
ServerName: cfg.SNI,
},
Fingerprint: fp,
TLSInsecure: cfg.Insecure,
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
