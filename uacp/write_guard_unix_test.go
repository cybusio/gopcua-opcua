//go:build unix

package uacp

import (
	"bytes"
	"io"
	"math/rand"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// largeWrite is more than the socket buffers of a loopback connection hold, so
// a write of it waits until the peer reads.
const largeWrite = 64 << 20

// waitFor fails the test if ch is not closed soon.
func waitFor(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("the guard was not called again")
	}
}

// A write the socket takes in parts asks the guard before each part, so it is
// cut off when the guard refuses before the last one.
func TestConnWriteGuardRefusesTheRestOfAPartialWrite(t *testing.T) {
	var refuse atomic.Bool
	var calls atomic.Int32
	blocked := make(chan struct{})
	c, raw := acceptGuarded(t, func() error {
		if refuse.Load() {
			return errGuard
		}
		// 1: Acknowledge, 2: first part of the large write, 3: the peer has
		// not read, so the socket takes little or nothing more.
		if calls.Add(1) == 3 {
			close(blocked)
		}
		return nil
	})

	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := c.Write(make([]byte, largeWrite))
		done <- result{n, err}
	}()
	waitFor(t, blocked)
	refuse.Store(true)

	got := requireClosed(t, raw)
	r := <-done
	require.ErrorIs(t, r.err, errGuard)
	require.Less(t, r.n, largeWrite)
	require.LessOrEqual(t, got, int64(r.n), "more bytes arrived than Write reported")
}

// A write that waited for a slow peer asks the guard before it writes anything
// more: the wait can outlast the condition the guard checks.
func TestConnWriteGuardIsAskedAfterTheWait(t *testing.T) {
	var full atomic.Bool
	var calls atomic.Int32
	c, raw := acceptGuarded(t, func() error {
		// Agree to the write that finds the socket full, refuse after it.
		if full.Load() && calls.Add(1) > 1 {
			return errGuard
		}
		return nil
	})

	// Fill the socket until it takes nothing, also after a pause.
	b := make([]byte, 1<<20)
	filled := int64(0)
	rc, err := c.SyscallConn()
	require.NoError(t, err)
	for refused := 0; refused < 3; {
		require.NoError(t, rc.Write(func(fd uintptr) bool {
			n, err := syscall.Write(int(fd), b)
			if err == syscall.EAGAIN {
				refused++
			} else {
				refused = 0
				filled += int64(max(n, 0))
			}
			return true
		}))
		time.Sleep(10 * time.Millisecond)
	}
	full.Store(true)

	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := c.Write(b)
		done <- result{n, err}
	}()
	require.Eventually(t, writeWaits, 10*time.Second, time.Millisecond, "the write does not wait")

	got := requireClosed(t, raw)
	r := <-done
	require.ErrorIs(t, r.err, errGuard)
	require.Zero(t, r.n, "written after the wait without asking the guard")
	require.LessOrEqual(t, got, filled)
}

// writeWaits reports whether a guarded write is waiting for its peer.
func writeWaits() bool {
	buf := make([]byte, 1<<20)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "[IO wait") && strings.Contains(g, "uacp.writeGuarded(") {
			return true
		}
	}
	return false
}

// The error of a write to a connection the peer reset reaches the caller, as
// it does without a guard.
func TestConnWriteGuardReportsAWriteError(t *testing.T) {
	var stop atomic.Bool
	c, raw := acceptGuarded(t, func() error {
		if stop.Load() {
			return errGuard
		}
		return nil
	})
	require.NoError(t, raw.SetLinger(0)) // close with RST
	require.NoError(t, raw.Close())
	// The read ends once the reset has arrived.
	require.NoError(t, c.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err := c.Read(make([]byte, 1))
	require.Error(t, err)
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded)

	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := c.Write([]byte("data"))
		done <- result{n, err}
	}()
	select {
	case r := <-done:
		require.Zero(t, r.n)
		var op *net.OpError
		require.ErrorAs(t, r.err, &op)
		require.Equal(t, "write", op.Op)
		var errno syscall.Errno
		require.ErrorAs(t, r.err, &errno)
		require.Contains(t, []syscall.Errno{syscall.EPIPE, syscall.ECONNRESET}, errno)
	case <-time.After(5 * time.Second):
		stop.Store(true) // or closing the connection waits for the write
		t.Fatal("the write did not end")
	}
}

// A guard that agrees does not change what arrives: a write the socket takes in
// parts arrives in order and complete, and so do writes of several goroutines.
func TestConnWriteGuardKeepsLargeWritesWhole(t *testing.T) {
	const writers, size = 4, 8 << 20
	c, raw := acceptGuarded(t, func() error { return nil })

	// Random data shows a part that is sent twice or from the wrong offset.
	// The first byte tells the writers apart.
	payloads := make([][]byte, writers)
	for i := range payloads {
		payloads[i] = make([]byte, size)
		rand.New(rand.NewSource(int64(i))).Read(payloads[i])
		payloads[i][0] = byte(i)
	}
	var wg sync.WaitGroup
	for i, b := range payloads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := c.Write(b)
			if err != nil || n != size {
				t.Errorf("writer %d: n=%d err=%v", i, n, err)
			}
		}()
	}

	seen := map[byte]bool{}
	b := make([]byte, size)
	for range writers {
		_, err := io.ReadFull(raw, b)
		require.NoError(t, err)
		require.Less(t, int(b[0]), writers, "writes were mixed or changed")
		require.True(t, bytes.Equal(payloads[b[0]], b), "writes were mixed or changed")
		seen[b[0]] = true
	}
	require.Len(t, seen, writers)
	wg.Wait()
}

// All parts of a write are written within one RawConn.Write, which keeps other
// writers out until it returns. Starting another one for the next part would
// let them in between. It would also fail here: RawConn.Write checks the
// deadline when it starts, and then only when the socket takes nothing.
func TestConnWriteGuardKeepsTheConnectionBetweenParts(t *testing.T) {
	var c *Conn
	var started atomic.Bool
	calls := 0
	c, _ = acceptGuarded(t, func() error {
		if !started.Load() {
			return nil // Acknowledge
		}
		calls++
		if calls == 1 {
			return c.SetWriteDeadline(time.Unix(1, 0))
		}
		return nil
	})
	started.Store(true)

	// The empty socket takes a first part, and the guard is asked for the next.
	n, err := c.Write(make([]byte, largeWrite))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Positive(t, n)
	require.Less(t, n, largeWrite)
	require.Greater(t, calls, 1, "the write gave up the connection after its first part")
}

// A guarded write that waits for the peer still ends at the write deadline and
// when the connection is closed.
func TestConnWriteGuardBlockedWriteEnds(t *testing.T) {
	tests := []struct {
		name string
		end  func(c *Conn)
		want error
	}{
		{"deadline", func(c *Conn) { _ = c.SetWriteDeadline(time.Now()) }, os.ErrDeadlineExceeded},
		{"close", func(c *Conn) { _ = c.Close() }, net.ErrClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			blocked := make(chan struct{})
			c, _ := acceptGuarded(t, func() error {
				if calls.Add(1) == 3 {
					close(blocked)
				}
				return nil
			})
			done := make(chan error, 1)
			go func() {
				_, err := c.Write(make([]byte, largeWrite))
				done <- err
			}()
			waitFor(t, blocked)
			tt.end(c)
			select {
			case err := <-done:
				require.ErrorIs(t, err, tt.want)
				var op *net.OpError
				require.ErrorAs(t, err, &op)
				require.Equal(t, "write", op.Op)
			case <-time.After(10 * time.Second):
				t.Fatal("the write did not end")
			}
		})
	}
}
