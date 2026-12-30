package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
)

var errGuardRefused = errors.New("not allowed to send")

// testGuard is a write guard that agrees until it is told to refuse.
type testGuard struct {
	mu       sync.Mutex
	refusing bool
	left     int // calls that still agree while refusing
	allowed  int
	refused  chan struct{} // closed at the first refusal
	onRefuse func()        // called once, from the guard
}

func newTestGuard() *testGuard { return &testGuard{refused: make(chan struct{})} }

func (g *testGuard) check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.refusing || g.left > 0 {
		if g.refusing {
			g.left--
		}
		g.allowed++
		return nil
	}
	select {
	case <-g.refused:
	default:
		close(g.refused)
		if g.onRefuse != nil {
			g.onRefuse()
		}
	}
	return errGuardRefused
}

// refuseAfter makes the guard refuse after n more calls.
func (g *testGuard) refuseAfter(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refusing, g.left = true, n
}

func (g *testGuard) allowedCalls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.allowed
}

// wire forwards one client connection to the server and records the type of
// every chunk that arrives from the server's socket, such as "MSGF".
type wire struct {
	url    string
	closed chan struct{} // closed when the server closed its connection

	mu     sync.Mutex
	chunks []string
}

func newWire(t *testing.T, addr string) *wire {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	w := &wire{url: "opc.tcp://" + ln.Addr().String(), closed: make(chan struct{})}
	go func() {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		srv, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer srv.Close()
		go func() { _, _ = io.Copy(srv, client) }()
		defer close(w.closed)
		for {
			b := make([]byte, 8)
			if _, err := io.ReadFull(srv, b); err != nil {
				return
			}
			var h uacp.Header
			if _, err := h.Decode(b); err != nil {
				return
			}
			body := make([]byte, h.MessageSize-8)
			if _, err := io.ReadFull(srv, body); err != nil {
				return
			}
			w.mu.Lock()
			w.chunks = append(w.chunks, string(b[:4]))
			w.mu.Unlock()
			if _, err := client.Write(append(b, body...)); err != nil {
				return
			}
		}
	}()
	return w
}

func (w *wire) received() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.chunks...)
}

func requireSoon(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(8 * time.Second):
		t.Fatal(msg)
	}
}

type guardedServer struct {
	*Server
	cancel  context.CancelFunc // of the context passed to Start
	addr    string
	node    *Node
	counter atomic.Int32 // the value of node, unless it has a fixed one
}

// startGuardedServer starts a server with one variable. value is its fixed
// value, or nil for one that send can change.
func startGuardedServer(t *testing.T, value any, guard func() error) *guardedServer {
	t.Helper()
	s := &guardedServer{}
	if value == nil {
		value = func() *ua.DataValue { return DataValueFromValue(s.counter.Load()) }
	}
	port := freePort(t)
	s.addr = fmt.Sprintf("127.0.0.1:%d", port)
	s.Server = New(
		EndPoint("127.0.0.1", port),
		EnableSecurity("None", ua.MessageSecurityModeNone),
		EnableAuthMode(ua.UserTokenTypeAnonymous),
		WriteGuard(guard),
	)
	ns := NewNodeNameSpace(s.Server, "test")
	s.node = ns.AddNewVariableNode("v", value)
	ns.Objects().AddRef(s.node, RefTypeIDHasComponent, true)

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	require.NoError(t, s.Start(ctx))
	t.Cleanup(func() {
		cancel()
		_ = s.Close()
	})
	return s
}

func (s *guardedServer) connect(t *testing.T) (*opcua.Client, *wire) {
	t.Helper()
	w := newWire(t, s.addr)
	c, err := opcua.NewClient(w.url,
		opcua.SecurityMode(ua.MessageSecurityModeNone),
		opcua.AutoReconnect(false),
		opcua.RequestTimeout(5*time.Second),
	)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, c.Connect(ctx))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = c.Close(ctx)
	})
	return c, w
}

func (s *guardedServer) read(c *opcua.Client) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := c.Read(ctx, &ua.ReadRequest{
		NodesToRead: []*ua.ReadValueID{{NodeID: s.node.ID(), AttributeID: ua.AttributeIDValue}},
	})
	return err
}

func (s *guardedServer) subscribe(t *testing.T, c *opcua.Client, interval time.Duration, keepAlive uint32, monitor bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	notify := make(chan *opcua.PublishNotificationData, 1000)
	go func() {
		for range notify {
		}
	}()
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{
		Interval:          interval,
		MaxKeepAliveCount: keepAlive,
		LifetimeCount:     10000,
	}, notify)
	require.NoError(t, err)
	if monitor {
		_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth,
			opcua.NewMonitoredItemCreateRequestWithDefaults(s.node.ID(), ua.AttributeIDValue, 1))
		require.NoError(t, err)
	}
}

// sendCase is one kind of message a server sends on an open connection.
type sendCase struct {
	name string
	// chunk is the type of the chunk the message is sent in.
	chunk string
	// prepare runs once, before the first send.
	prepare func(t *testing.T, s *guardedServer, c *opcua.Client)
	// send makes the server send the message.
	send func(s *guardedServer, c *opcua.Client)
}

var sendCases = []sendCase{
	{
		name:  "Read response",
		chunk: "MSGF",
		send:  func(s *guardedServer, c *opcua.Client) { _ = s.read(c) },
	},
	{
		// The keep-alive is due after 10 s, so what is sent before is data.
		name:  "Publish response with data",
		chunk: "MSGF",
		prepare: func(t *testing.T, s *guardedServer, c *opcua.Client) {
			s.subscribe(t, c, 100*time.Millisecond, 100, true)
		},
		send: func(s *guardedServer, _ *opcua.Client) {
			s.counter.Add(1)
			s.ChangeNotification(s.node.ID())
		},
	},
	{
		name:  "Publish keep-alive",
		chunk: "MSGF",
		prepare: func(t *testing.T, s *guardedServer, c *opcua.Client) {
			s.subscribe(t, c, 20*time.Millisecond, 2, false)
		},
		send: func(*guardedServer, *opcua.Client) {}, // the server sends it by itself
	},
	{
		name:  "OpenSecureChannel response of a renewal",
		chunk: "OPNF",
		send: func(_ *guardedServer, c *opcua.Client) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = c.SecureChannel().Renew(ctx)
		},
	},
}

// Once the guard refuses, no message of any kind reaches the socket and the
// connection is closed.
func TestWriteGuard_RefusesEveryMessage(t *testing.T) {
	for _, tt := range sendCases {
		t.Run(tt.name, func(t *testing.T) {
			g := newTestGuard()
			s := startGuardedServer(t, nil, g.check)
			c, w := s.connect(t)
			if tt.prepare != nil {
				tt.prepare(t, s, c)
			}

			// The message is sent while the guard agrees.
			before := len(w.received())
			tt.send(s, c)
			require.Eventually(t, func() bool { return len(w.received()) > before }, 8*time.Second, 5*time.Millisecond)
			require.Equal(t, tt.chunk, w.received()[before])

			g.refuseAfter(0)
			tt.send(s, c)
			requireSoon(t, g.refused, "the guard was not asked")
			requireSoon(t, w.closed, "the connection was not closed")
			require.LessOrEqual(t, len(w.received()), g.allowedCalls(), "a chunk was sent that the guard did not allow")
		})
	}
}

// helloChunk returns the Hello a client opens a connection with.
func helloChunk(t *testing.T, endpoint string) []byte {
	t.Helper()
	body, err := ua.Encode(&uacp.Hello{
		ReceiveBufSize: uacp.DefaultReceiveBufSize,
		SendBufSize:    uacp.DefaultSendBufSize,
		EndpointURL:    endpoint,
	})
	require.NoError(t, err)
	h := uacp.Header{MessageType: "HEL", ChunkType: 'F', MessageSize: uint32(8 + len(body))}
	hdr, err := h.Encode()
	require.NoError(t, err)
	return append(hdr, body...)
}

// The Acknowledge and the Error messages are written before a secure channel
// exists. They ask the guard too.
func TestWriteGuard_RefusesConnectionProtocolMessages(t *testing.T) {
	garbage := func(typ string) []byte { return append([]byte(typ), 12, 0, 0, 0, 1, 2, 3, 4) }
	tests := []struct {
		name  string
		hello bool // complete the handshake first
		send  func(t *testing.T, s *guardedServer) []byte
		reply string
	}{
		{"Acknowledge", false, func(t *testing.T, s *guardedServer) []byte { return helloChunk(t, s.URLs()[0]) }, "ACKF"},
		{"Error for the first message", false, func(*testing.T, *guardedServer) []byte { return garbage("XXXF") }, "ERRF"},
		{"Error for OpenSecureChannel", true, func(*testing.T, *guardedServer) []byte { return garbage("OPNF") }, "ERRF"},
	}
	for _, tt := range tests {
		for _, refuse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/refuse=%t", tt.name, refuse), func(t *testing.T) {
				g := newTestGuard()
				s := startGuardedServer(t, nil, g.check)
				c, err := net.Dial("tcp", s.addr)
				require.NoError(t, err)
				defer c.Close()
				require.NoError(t, c.SetDeadline(time.Now().Add(8*time.Second)))
				if tt.hello {
					_, err = c.Write(helloChunk(t, s.URLs()[0]))
					require.NoError(t, err)
					_, err = io.ReadFull(c, make([]byte, 28)) // Acknowledge
					require.NoError(t, err)
				}
				if refuse {
					g.refuseAfter(0)
				}

				_, err = c.Write(tt.send(t, s))
				require.NoError(t, err)
				b := make([]byte, 4)
				n, err := io.ReadFull(c, b)
				if !refuse {
					require.NoError(t, err)
					require.Equal(t, tt.reply, string(b))
					return
				}
				require.Zero(t, n, "the server sent %q", b[:n])
				var ne net.Error
				require.False(t, errors.As(err, &ne) && ne.Timeout(), "the connection was not closed")
				requireSoon(t, g.refused, "the guard was not asked")
			})
		}
	}
}

// The guard is asked for every chunk, so a message can be cut off between two
// chunks. Its final chunk is then never sent.
func TestWriteGuard_RefusesBetweenChunks(t *testing.T) {
	g := newTestGuard()
	// 1 MiB is 17 chunks of 64 KiB.
	s := startGuardedServer(t, make([]byte, 1<<20), g.check)
	c, w := s.connect(t)
	require.NoError(t, s.read(c))
	before := len(w.received())

	// Four writes carry at least one chunk, also if the socket takes a chunk
	// in parts, and at most four.
	g.refuseAfter(4)
	require.Error(t, s.read(c))
	requireSoon(t, g.refused, "the guard was not asked")
	requireSoon(t, w.closed, "the connection was not closed")
	chunks := w.received()[before:]
	require.NotEmpty(t, chunks)
	require.LessOrEqual(t, len(chunks), 4)
	require.NotContains(t, chunks, "MSGF", "the message was completed")
}

// Many connections ask the guard at the same time, from their request handling
// and from their Subscriptions.
func TestWriteGuard_ConcurrentSends(t *testing.T) {
	const clients = 8
	g := newTestGuard()
	s := startGuardedServer(t, nil, g.check)

	var wires []*wire
	var wg sync.WaitGroup
	for range clients {
		c, w := s.connect(t)
		wires = append(wires, w)
		s.subscribe(t, c, 5*time.Millisecond, 1, true)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for s.read(c) == nil {
				}
			}()
		}
	}
	require.Eventually(t, func() bool { return g.allowedCalls() > 100*clients }, 20*time.Second, 5*time.Millisecond)

	g.refuseAfter(0)
	sent := 0
	for _, w := range wires {
		requireSoon(t, w.closed, "a connection was not closed")
		sent += len(w.received())
	}
	require.LessOrEqual(t, sent, g.allowedCalls(), "a chunk was sent that the guard did not allow")
	wg.Wait()

	start := time.Now()
	require.NoError(t, s.Close())
	require.Less(t, time.Since(start), 5*time.Second, "Close waited for its timeout")
}

// An application closes the server when it may no longer serve, and the guard
// can be the first to notice. Closing waits for a guard that runs, so the guard
// starts it, or cancels the context of Start, and does not wait.
func TestWriteGuard_GuardStartsClose(t *testing.T) {
	ways := []struct {
		name  string
		start func(s *guardedServer) // called from the guard
	}{
		{"Close", func(*guardedServer) {}},
		{"cancel, then Close", func(s *guardedServer) { s.cancel() }},
	}
	for _, way := range ways {
		start := func(t *testing.T) (*testGuard, *guardedServer, chan struct{}) {
			t.Helper()
			g := newTestGuard()
			s := startGuardedServer(t, nil, g.check)
			closed := make(chan struct{})
			g.onRefuse = func() {
				way.start(s)
				go func() {
					defer close(closed)
					_ = s.Close()
				}()
				// Let the close run into any lock the caller of the guard
				// holds.
				time.Sleep(50 * time.Millisecond)
			}
			return g, s, closed
		}
		requireCloses := func(t *testing.T, g *testGuard, closed <-chan struct{}) {
			t.Helper()
			requireSoon(t, g.refused, "the guard was not asked")
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("Close did not return")
			}
		}

		for _, tt := range sendCases {
			t.Run(way.name+"/"+tt.name, func(t *testing.T) {
				g, s, closed := start(t)
				c, w := s.connect(t)
				if tt.prepare != nil {
					tt.prepare(t, s, c)
				}
				g.refuseAfter(0)
				tt.send(s, c)
				requireCloses(t, g, closed)
				requireSoon(t, w.closed, "the connection was not closed")
			})
		}

		t.Run(way.name+"/Acknowledge", func(t *testing.T) {
			g, s, closed := start(t)
			g.refuseAfter(0)
			c, err := net.Dial("tcp", s.addr)
			require.NoError(t, err)
			defer c.Close()
			_, err = c.Write(helloChunk(t, s.URLs()[0]))
			require.NoError(t, err)
			requireCloses(t, g, closed)
		})
	}
}
