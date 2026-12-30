package uacp

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var errGuard = errors.New("not allowed to send")

// acceptGuarded returns the server side of a connection whose listener has
// guard, after the handshake, and the raw client side.
func acceptGuarded(t *testing.T, guard func() error) (*Conn, *net.TCPConn) {
	t.Helper()
	ln, err := Listen(context.Background(), "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	ln.SetWriteGuard(guard)

	type result struct {
		conn *Conn
		err  error
	}
	accepted := make(chan result, 1)
	go func() {
		c, err := ln.Accept(context.Background())
		accepted <- result{c, err}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(20*time.Second)))
	client, err := NewConn(raw.(*net.TCPConn), nil)
	require.NoError(t, err)
	require.NoError(t, client.Handshake(context.Background(), "opc.tcp://127.0.0.1:0"))
	require.NoError(t, raw.SetDeadline(time.Now().Add(20*time.Second)))

	r := <-accepted
	require.NoError(t, r.err)
	t.Cleanup(func() { _ = r.conn.TCPConn.Close() })
	return r.conn, raw.(*net.TCPConn)
}

// requireClosed reads c until the peer closes it and returns the number of
// bytes that arrived.
func requireClosed(t *testing.T, c net.Conn) int64 {
	t.Helper()
	n, err := io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) {
		require.False(t, ne.Timeout(), "the connection was not closed")
	}
	return n
}

// Every way to write through a Conn asks the guard. Once it refuses, nothing
// reaches the socket, the connection is closed, and the caller gets the error.
func TestConnWriteGuardRefuses(t *testing.T) {
	tests := []struct {
		name  string
		write func(c *Conn) error
	}{
		{"Write", func(c *Conn) error { _, err := c.Write([]byte("data")); return err }},
		{"ReadFrom", func(c *Conn) error { _, err := c.ReadFrom(strings.NewReader("data")); return err }},
		{"io.Copy", func(c *Conn) error { _, err := io.Copy(c, io.LimitReader(strings.NewReader("data"), 4)); return err }},
		{"Send", func(c *Conn) error { return c.Send("ACKF", &Acknowledge{}) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var refuse atomic.Bool
			c, raw := acceptGuarded(t, func() error {
				if refuse.Load() {
					return errGuard
				}
				return nil
			})

			// While the guard agrees, the write goes out.
			require.NoError(t, tt.write(c))
			_, err := io.ReadFull(raw, make([]byte, 4))
			require.NoError(t, err)

			refuse.Store(true)
			// The part of the first write not read above.
			rest := map[string]int64{"Send": 24}[tt.name]
			require.ErrorIs(t, tt.write(c), errGuard)
			require.Equal(t, rest, requireClosed(t, raw), "bytes arrived after the guard refused")

			// The connection stays closed when the guard agrees again.
			refuse.Store(false)
			require.ErrorIs(t, tt.write(c), net.ErrClosed)
		})
	}
}

// SendError drops its error, so it is checked on the wire alone.
func TestConnWriteGuardRefusesErrorMessage(t *testing.T) {
	var refuse atomic.Bool
	c, raw := acceptGuarded(t, func() error {
		if refuse.Load() {
			return errGuard
		}
		return nil
	})
	refuse.Store(true)
	c.SendError(0)
	require.Zero(t, requireClosed(t, raw))
}

// Without a guard a Conn writes as the TCPConn it embeds does.
func TestConnWithoutWriteGuard(t *testing.T) {
	c, raw := acceptGuarded(t, nil)
	b := make([]byte, 5)

	n, err := c.Write([]byte("hello"))
	require.NoError(t, err)
	require.Equal(t, 5, n)
	_, err = io.ReadFull(raw, b)
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))

	n64, err := c.ReadFrom(strings.NewReader("again"))
	require.NoError(t, err)
	require.EqualValues(t, 5, n64)
	_, err = io.ReadFull(raw, b)
	require.NoError(t, err)
	require.Equal(t, "again", string(b))

	require.NoError(t, c.Close())
	_, err = c.Write([]byte("x"))
	require.ErrorIs(t, err, net.ErrClosed)
}
