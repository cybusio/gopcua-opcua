//go:build unix

package uacp

import (
	"io"
	"net"
	"os"
	"syscall"
)

// writeGuarded writes b to c and calls guard directly before every write(2).
// When guard returns an error, writeGuarded stops and returns that error with
// refused set. TCPConn.Write would wait for a slow peer and then write the rest
// by itself.
//
// All of b is written within one RawConn.Write, which keeps other writers of c
// out until it returns, as TCPConn.Write does.
func writeGuarded(c *net.TCPConn, b []byte, guard func() error) (n int, refused bool, err error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	var guardErr, writeErr error
	err = rc.Write(func(fd uintptr) bool {
		for n < len(b) {
			if guardErr = guard(); guardErr != nil {
				return true
			}
			m, e := syscall.Write(int(fd), b[n:])
			n += max(m, 0) // -1 with an error
			switch {
			case e == syscall.EAGAIN:
				// Wait until the socket is writable, the write deadline
				// passes, or c is closed. Only the first calls this
				// function again.
				return false
			case e == syscall.EINTR:
			case e != nil:
				writeErr = os.NewSyscallError("write", e)
				return true
			case m == 0:
				writeErr = io.ErrUnexpectedEOF
				return true
			}
		}
		return true
	})
	if guardErr != nil {
		return n, true, guardErr
	}
	if err != nil {
		// Report a deadline or a close as TCPConn.Write does, not as
		// "raw-write".
		if op, ok := err.(*net.OpError); ok {
			op.Op = "write"
		}
		return n, false, err
	}
	if writeErr != nil {
		return n, false, &net.OpError{Op: "write", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: writeErr}
	}
	return n, false, nil
}
