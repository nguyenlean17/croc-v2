package relay

import (
	"bytes"
	"context"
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

	// Sender joins first and sends handshake before receiver arrives.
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
