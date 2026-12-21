package conf

import (
	"encoding/json"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type SplitAnyTLSConfig struct {
	PeerA       string          `json:"peer_a"`
	PeerB       string          `json:"peer_b"`
	SNI         string          `json:"sni"`
	PSK         string          `json:"psk"`
	Fingerprint string          `json:"fingerprint"`
	Insecure    bool            `json:"insecure"`
	Interface   string          `json:"interface,omitempty"`
	Mark        int32           `json:"mark,omitempty"`
	Policy      json.RawMessage `json:"policy,omitempty"`
}

func (c *SplitAnyTLSConfig) Build() (proto.Message, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return wrapperspb.Bytes(b), nil
}
