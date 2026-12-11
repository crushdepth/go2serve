// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// startH2 serves root over TLS with HTTP/2 through the same handler and
// listener wrapping as run(), with the given write-stall timeout. It returns
// the address and a counter of handlers currently running.
func startH2(t *testing.T, root string, stall time.Duration) (string, *atomic.Int32) {
	t.Helper()
	certPath, keyPath := writeSelfSigned(t, t.TempDir())
	tlsCfg, err := manualTLSConfig(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	fh, err := newFileHandler(root, true)
	if err != nil {
		t.Fatal(err)
	}
	active := new(atomic.Int32)
	counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active.Add(1)
		defer active.Add(-1)
		fh.ServeHTTP(w, r)
	})
	srv := newServer("", streamStallGuard(securityHeaders(counted, "", ""), stall), 30*time.Second, 0, nil)
	srv.TLSConfig = tlsCfg
	ln, err := listen("127.0.0.1:0", listenConfig{perIP: 100, stall: stall})
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), active
}

// HTTP/2 slow read: a client that keeps its TCP connection healthy but grants
// its streams no flow-control window must not pin handlers (and open files)
// forever. Before streamStallGuard every handler here stayed blocked.
func TestHTTP2FlowControlStall(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "big.bin"), make([]byte, 4<<20), 0o644)
	const stall = 500 * time.Millisecond
	addr, active := startH2(t, root, stall)

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p := conn.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q, want h2", p)
	}
	var wmu sync.Mutex
	fr := http2.NewFramer(conn, conn)
	wmu.Lock()
	conn.Write([]byte(http2.ClientPreface))
	fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	wmu.Unlock()

	var rst atomic.Int32
	go func() { // keep reading so TCP never backs up: only flow control stalls
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					wmu.Lock()
					fr.WriteSettingsAck()
					wmu.Unlock()
				}
			case *http2.PingFrame:
				if !f.IsAck() {
					wmu.Lock()
					fr.WritePing(true, f.Data)
					wmu.Unlock()
				}
			case *http2.RSTStreamFrame:
				rst.Add(1)
			}
		}
	}()

	const streams = 50
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for i := 0; i < streams; i++ {
		hb.Reset()
		enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
		enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
		enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "example.com"})
		enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/big.bin"})
		wmu.Lock()
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true})
		wmu.Unlock()
	}

	// Wait until the handlers have started, then for them all to be released.
	deadline := time.Now().Add(10 * time.Second)
	for active.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	for active.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := active.Load(); n != 0 {
		t.Fatalf("%d of %d handlers still blocked on a zero flow-control window after 10s (stall %v)", n, streams, stall)
	}
	time.Sleep(100 * time.Millisecond)
	if got := rst.Load(); got != streams {
		t.Errorf("got %d RST_STREAM frames, want %d", got, streams)
	}
}

// The per-stream deadline must not cut off a client that is reading normally,
// even for a response that takes many stall periods to send.
func TestHTTP2NormalDownloadUnaffected(t *testing.T) {
	root := t.TempDir()
	const size = 8 << 20
	os.WriteFile(filepath.Join(root, "big.bin"), make([]byte, size), 0o644)
	addr, _ := startH2(t, root, 200*time.Millisecond)

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
	resp, err := client.Get("https://" + addr + "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("got %s, want HTTP/2", resp.Proto)
	}
	// Read in small slices with pauses well under the stall period, so the
	// transfer as a whole takes longer than several stall periods.
	var n int64
	buf := make([]byte, 256<<10)
	start := time.Now()
	for {
		m, err := resp.Body.Read(buf)
		n += int64(m)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("download failed after %d bytes, %v: %v", n, time.Since(start), err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n != size {
		t.Fatalf("got %d bytes, want %d", n, size)
	}
	if el := time.Since(start); el < 3*200*time.Millisecond {
		t.Logf("note: transfer took only %v; it should span several stall periods", el)
	}
}

// One IP must not be able to hold more in-progress requests than
// --max-conns-per-ip by multiplexing HTTP/2 streams that it never lets the
// server answer. That includes requests the rate limiter refuses: a 429 has a
// body, so it also waits on the zero flow-control window. Requests over the
// cap must be refused at once with a header-only 429, which cannot block.
func TestHTTP2RequestLimit(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "big.bin"), make([]byte, 1<<20), 0o644)
	certPath, keyPath := writeSelfSigned(t, t.TempDir())
	tlsCfg, err := manualTLSConfig(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	fh, err := newFileHandler(root, true)
	if err != nil {
		t.Fatal(err)
	}
	rl := newRateLimiter(1, 1, nil) // all but the first request get a 429 with a body
	defer rl.stop()
	const perIP, streams = 10, 80
	inFlight := new(atomic.Int32) // requests admitted by requestLimit and not yet finished
	counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		defer inFlight.Add(-1)
		rl.wrap(fh).ServeHTTP(w, r)
	})
	h := streamStallGuard(securityHeaders(requestLimit(counted, perIP, nil), "", ""), 30*time.Second)
	srv := newServer("", h, 30*time.Second, 0, nil)
	srv.TLSConfig = tlsCfg
	ln, err := listen("127.0.0.1:0", listenConfig{perIP: perIP, stall: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var wmu sync.Mutex
	fr := http2.NewFramer(conn, conn)
	conn.Write([]byte(http2.ClientPreface))
	fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})

	var refused atomic.Int32 // streams ended by a header-only 429
	go func() {
		dec := hpack.NewDecoder(4096, nil)
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					wmu.Lock()
					fr.WriteSettingsAck()
					wmu.Unlock()
				}
			case *http2.HeadersFrame:
				fields, _ := dec.DecodeFull(f.HeaderBlockFragment())
				for _, hf := range fields {
					if hf.Name == ":status" && hf.Value == "429" && f.StreamEnded() {
						refused.Add(1)
					}
				}
			}
		}
	}()

	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for i := 0; i < streams; i++ {
		hb.Reset()
		enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
		enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
		enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "example.com"})
		enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/big.bin"})
		wmu.Lock()
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true})
		wmu.Unlock()
	}

	deadline := time.Now().Add(5 * time.Second)
	for refused.Load() < streams-perIP && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := refused.Load(); got != streams-perIP {
		t.Errorf("%d streams refused with a header-only 429, want %d", got, streams-perIP)
	}
	if got := inFlight.Load(); got > perIP {
		t.Errorf("%d requests in progress from one IP, want at most %d", got, perIP)
	}
}
