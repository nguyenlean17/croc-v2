package ws

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebSocket_RoundtripAndConcurrentWrites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, 0)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			msg, err := c.ReadBinary()
			if err != nil {
				return
			}
			if err := c.WriteBinary(msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, err := Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cli.Close()

	// Concurrent writes must not corrupt framing under -race.
	const n = 20
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte(id + 1)}, 1024+id*17)
			if err := cli.WriteBinary(payload); err != nil {
				t.Errorf("WriteBinary(%d): %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		got, err := cli.ReadBinary()
		if err != nil {
			t.Fatalf("ReadBinary(%d): %v", i, err)
		}
		if len(got) < 1024 {
			t.Fatalf("short message %d: len=%d", i, len(got))
		}
	}
}
