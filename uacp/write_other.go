//go:build !unix

package uacp

import "net"

// writeGuarded writes b to c after calling guard. When guard returns an error,
// nothing is written and writeGuarded returns that error with refused set. A
// write that waits for a slow peer goes on without calling guard again.
func writeGuarded(c *net.TCPConn, b []byte, guard func() error) (n int, refused bool, err error) {
	if err := guard(); err != nil {
		return 0, true, err
	}
	n, err = c.Write(b)
	return n, false, err
}
