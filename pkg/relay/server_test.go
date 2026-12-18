package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/ws"
)

func TestRelay_PairAndForwardWithBacklog(t *testing.T) {
	srv := NewServer(Config{WSPath: "/ws"})
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	base := "ws" + strings.TrimPrefix(ts.URL, "http")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sender, err := ws.Dial(ctx, base+"/ws?room=room123&role=sender", nil)
	if err != nil {
		t.Fatalf("dial sender: %v", err)
	}
	defer sender.Close()

	hello := []byte("sender-hello-pake")
	if err := sender.WriteBinary(hello); err != nil {
		t.Fatalf("sender write: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	recv, err := ws.Dial(ctx, base+"/ws?room=room123&role=receiver", nil)
	if err != nil {
		t.Fatalf("dial receiver: %v", err)
	}
	defer recv.Close()

	got, err := recv.ReadBinary()
	if err != nil {
		t.Fatalf("recv read: %v", err)
	}
	if !bytes.Equal(got, hello) {
		t.Fatalf("got %q want %q", got, hello)
	}

	reply := []byte("receiver-ready")
	if err := recv.WriteBinary(reply); err != nil {
		t.Fatalf("recv write: %v", err)
	}
	gotReply, err := sender.ReadBinary()
	if err != nil {
		t.Fatalf("sender read: %v", err)
	}
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("got %q want %q", gotReply, reply)
	}
}

func TestRelay_MultiPeerRoutedUnicastAndBroadcast(t *testing.T) {
	srv := NewServer(Config{WSPath: "/ws"})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	base := "ws" + strings.TrimPrefix(ts.URL, "http")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p1, err := ws.Dial(ctx, base+"/ws?room=swarm1&role=sender&peer=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p1.Close()
	p2, err := ws.Dial(ctx, base+"/ws?room=swarm1&role=receiver&peer=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	p3, err := ws.Dial(ctx, base+"/ws?room=swarm1&role=receiver&peer=3", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p3.Close()

	// Unicast from peer 1 -> peer 2
	frame := make([]byte, 8+5)
	binary.BigEndian.PutUint64(frame[:8], 2)
	copy(frame[8:], "hello")
	if err := p1.WriteBinary(frame); err != nil {
		t.Fatal(err)
	}
	got2, err := p2.ReadBinary()
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint64(got2[:8]) != 1 || string(got2[8:]) != "hello" {
		t.Fatalf("unicast mismatch: src=%d payload=%q", binary.BigEndian.Uint64(got2[:8]), string(got2[8:]))
	}

	// Broadcast from peer 2 -> peers 1 and 3
	bcast := make([]byte, 8+4)
	binary.BigEndian.PutUint64(bcast[:8], 0)
	copy(bcast[8:], "have")
	if err := p2.WriteBinary(bcast); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*ws.Conn{"p1": p1, "p3": p3} {
		g, err := c.ReadBinary()
		if err != nil {
			t.Fatalf("%s read: %v", name, err)
		}
		if binary.BigEndian.Uint64(g[:8]) != 2 || string(g[8:]) != "have" {
			t.Fatalf("%s broadcast mismatch: src=%d payload=%q", name, binary.BigEndian.Uint64(g[:8]), string(g[8:]))
		}
	}
}
