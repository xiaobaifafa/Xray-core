package splitanytls

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	stdnet "net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/client"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestSinglePeerFallbackAndEmptyPeersRejected(t *testing.T) {
	// Both peer_a and peer_b empty must fail.
	rawEmpty, _ := json.Marshal(Config{PSK: "test-psk"})
	if _, err := New(context.Background(), wrapperspb.Bytes(rawEmpty)); err == nil {
		t.Fatal("expected error when both peer_a and peer_b are empty")
	}

	// Single peer_a (TLS mode) must be accepted for duplex fallback.
	rawSingle, _ := json.Marshal(Config{
		PeerA:     "127.0.0.1:1",
		SNI:       "localhost",
		PSK:       "test-psk",
		Insecure:  true,
		Interface: "",
	})
	h, err := New(context.Background(), wrapperspb.Bytes(rawSingle))
	if err != nil {
		t.Fatalf("expected single-peer config to succeed, got %v", err)
	}
	_ = h.Close()
}

func TestNormalizeRealityFingerprintAndSocketConfig(t *testing.T) {
	if got := normalizeRealityFingerprint(""); got != "chrome" {
		t.Fatalf("empty fp = %q, want chrome", got)
	}
	if got := normalizeRealityFingerprint("GoLang"); got != "chrome" {
		t.Fatalf("golang fp = %q, want chrome", got)
	}
	if got := normalizeRealityFingerprint(" Safari "); got != "safari" {
		t.Fatalf("safari fp = %q, want safari", got)
	}
	if sc := buildSocketConfig("   ", 0); sc != nil {
		t.Fatalf("expected nil SocketConfig for empty interface/mark, got %+v", sc)
	}
	if sc := buildSocketConfig(" Ethernet ", 255); sc == nil || sc.Interface != "Ethernet" || sc.Mark != 255 {
		t.Fatalf("unexpected SocketConfig: %+v", sc)
	}
}

func TestDialXrayRealityBlackholeTimesOutPromptly(t *testing.T) {
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn stdnet.Conn) {
				defer conn.Close()
				<-done
			}(c)
		}
	}()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ep := client.PeerEndpoint{
		ID:           client.PeerA,
		Addr:         ln.Addr().String(),
		ServerName:   "www.cloudflare.com",
		SecurityMode: "reality",
		PublicKey:    base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		ShortID:      "01020304",
	}

	start := time.Now()
	_, err = dialXrayRealityWithTimeout(context.Background(), ep, "chrome", nil, 500*time.Millisecond, 250*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected blackhole REALITY handshake to fail on timeout")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("blackhole REALITY handshake took %v, expected prompt timeout", elapsed)
	}
}
