package server

import (
	"context"
	"crypto/rsa"
	"io"
	mrand "math/rand"
	"sync"
	"time"

	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
	"github.com/gopcua/opcua/uasc"
)

// maxQueuedRequests is the number of requests of one secure channel that wait
// while an earlier request of that channel is handled. A request that arrives
// when that many are waiting is answered at once with Bad_ResourceUnavailable
// and not handled.
const maxQueuedRequests = 64

// requestHandler handles one service request of a secure channel and sends
// its response.
type requestHandler func(ctx context.Context, sc *uasc.SecureChannel, reqID uint32, req ua.Request)

type channelBroker struct {
	endpoints map[string]*ua.EndpointDescription

	wg sync.WaitGroup

	// mu protects concurrent modification of s, end, closed, secureChannelID,
	// and secureTokenID
	mu sync.RWMutex
	// closed is set by Close; no channel is registered after it
	closed bool
	// s is a slice of all SecureChannels watched by the channelBroker
	s map[uint32]*uasc.SecureChannel
	// end ends the secure channel with the same id in s and closes its
	// transport connection.
	end map[uint32]func()

	// Next Secure Channel ID to issue to a client
	secureChannelID uint32

	// Next Token ID to issue to a client
	secureTokenID uint32

	logger Logger

	// offeredSecurityPolicies maps each security policy the server offers
	// to the message security modes it is offered with; the pairs a client
	// may open a secure channel with. nil accepts every pair.
	offeredSecurityPolicies map[string][]ua.MessageSecurityMode
}

// offeredSecurityPoliciesOf collects the (SecurityPolicyURI, MessageSecurityMode)
// pairs the server offers on its endpoints, keyed by policy. A server with no
// security enabled offers no pair and gets nil, which leaves its channels
// accepting every pair as before.
func offeredSecurityPoliciesOf(secs []security) map[string][]ua.MessageSecurityMode {
	if len(secs) == 0 {
		return nil
	}
	m := make(map[string][]ua.MessageSecurityMode, len(secs))
	for _, sec := range secs {
		m[sec.secPolicy] = append(m[sec.secPolicy], sec.secMode)
	}
	return m
}

func newChannelBroker(logger Logger, offeredSecurityPolicies map[string][]ua.MessageSecurityMode) *channelBroker {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	return &channelBroker{
		endpoints:               make(map[string]*ua.EndpointDescription),
		s:                       make(map[uint32]*uasc.SecureChannel),
		end:                     make(map[uint32]func()),
		secureChannelID:         uint32(rng.Int31()),
		secureTokenID:           uint32(rng.Int31()),
		logger:                  logger,
		offeredSecurityPolicies: offeredSecurityPolicies,
	}
}

// RegisterConn connects a new UACP connection to the channel broker's list
// of connections and starts waiting for data on it. Each service request is
// passed to handle.
//
// The requests of the channel are handled one at a time, in the order they
// arrive, on a goroutine of the channel, so that a request that takes long
// delays no other channel. The channel keeps reading meanwhile, so that
// OpenSecureChannel and CloseSecureChannel are processed, and queues further
// requests, up to maxQueuedRequests.
//
// Blocks until the context is done, the connection closes, or a critical error
func (c *channelBroker) RegisterConn(ctx context.Context, conn *uacp.Conn, localCert []byte, localKey *rsa.PrivateKey, handle requestHandler) error {
	cfg := defaultChannelConfig()
	cfg.Certificate = localCert
	cfg.LocalKey = localKey
	cfg.OfferedSecurityPolicies = c.offeredSecurityPolicies

	c.mu.Lock()
	c.secureChannelID++
	c.secureTokenID++
	secureChannelID := c.secureChannelID
	secureTokenID := c.secureTokenID
	sequenceNumber := uint32(mrand.Int31n(1023) + 1)
	c.mu.Unlock()

	errch := make(chan error, 1)
	sc, err := uasc.NewServerSecureChannel(
		"", // todo(fs): this is most likely wrong
		conn,
		cfg,
		errch,
		secureChannelID,
		sequenceNumber,
		secureTokenID,
	)
	if err != nil {
		if c.logger != nil {
			c.logger.Error("Error creating secure channel for new connection: %s", err)
		}
		return err
	}

	// The channel ends when ctx is done, because the caller cancelled it or
	// Close stops the server. Closing the transport connection then ends a
	// read that waits for the client, so the receive loop returns without
	// the client's help.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	end := func() {
		cancel()
		conn.Close()
	}
	stop := context.AfterFunc(ctx, end)
	defer stop()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		// Close the connection, or the client waits for its own timeout.
		end()
		return io.EOF
	}
	c.s[secureChannelID] = sc
	c.end[secureChannelID] = end
	// Add under mu, before Close can set closed and start waiting, so wg.Add never runs
	// concurrently with wg.Wait.
	c.wg.Add(1)
	if c.logger != nil {
		c.logger.Info("Registered new channel (id %d) now at %d channels", secureChannelID, len(c.s))
	}
	c.mu.Unlock()

	// The requests of the channel wait in queue for serveRequests. Ending ctx
	// ends serveRequests once the request it handles, if any, returns; the
	// requests still waiting are dropped and the response of that request is
	// not sent, as the channel is gone.
	queue := make(chan *uasc.MessageBody, maxQueuedRequests)
	go c.serveRequests(ctx, sc, queue, handle)

outer:
	for {
		select {
		case <-ctx.Done():
			// todo(fs): return error?
			if c.logger != nil {
				c.logger.Warn("Context done, closing Secure Channel %d", secureChannelID)
			}
			break outer

		default:
			msg := sc.Receive(ctx)
			if ctx.Err() != nil {
				// The connection was closed because ctx is done. A request
				// read meanwhile is not handled.
				if c.logger != nil {
					c.logger.Warn("Context done, closing Secure Channel %d", secureChannelID)
				}
				break outer
			}
			if msg.Err == io.EOF {
				if c.logger != nil {
					c.logger.Warn("Secure Channel %d closed", secureChannelID)
				}
				break outer
			} else if msg.Err != nil {
				if c.logger != nil {
					c.logger.Error("Secure Channel %d error: %s", secureChannelID, msg.Err)
				}
				break outer
			}
			c.queueRequest(ctx, sc, queue, msg)
		}
	}
	cancel()

	// Close the connection before the channel: it unblocks a sender
	// stuck in the connection write while holding the channel's send
	// lock, which sc.Close() - whose CloseSecureChannel send needs the
	// same lock - would otherwise wait on forever. With the stuck write
	// failed and the lock released, sc.Close() marks the channel closed;
	// the closed connection is what makes a later send fail instead of
	// vanishing into the socket.
	_ = conn.Close()
	_ = sc.Close()

	c.mu.Lock()
	delete(c.s, secureChannelID)
	delete(c.end, secureChannelID)
	c.mu.Unlock()
	c.wg.Done()

	return nil
}

// queueRequest queues the service request in msg for serveRequests without
// waiting. When maxQueuedRequests requests of the channel are already
// waiting, the request is answered with Bad_ResourceUnavailable, "An
// operating system resource is not available." (Part 4 §7.38.2 Table 178),
// with its requestHandle in the ResponseHeader (Part 4 §7.33), and not
// handled. The answer is sent
// from the receive loop of the channel, so it can only wait for that
// channel's own connection.
func (c *channelBroker) queueRequest(ctx context.Context, sc *uasc.SecureChannel, queue chan<- *uasc.MessageBody, msg *uasc.MessageBody) {
	req := msg.Request()
	if req == nil {
		// OpenSecureChannel is handled by the secure channel itself and
		// leaves an empty message.
		if resp := msg.Response(); resp != nil && c.logger != nil {
			c.logger.Error("Secure Channel %d: server received response %T", msg.SecureChannelID, resp)
		}
		return
	}

	select {
	case queue <- msg:
		return
	default:
	}

	if c.logger != nil {
		c.logger.Warn("Secure Channel %d: %d requests waiting, rejecting %T", msg.SecureChannelID, maxQueuedRequests, req)
	}
	var handle uint32
	if hdr := req.Header(); hdr != nil {
		handle = hdr.RequestHandle
	}
	fault := &ua.ServiceFault{ResponseHeader: responseHeader(handle, ua.StatusBadResourceUnavailable)}
	if err := sc.SendResponseWithContext(ctx, msg.RequestID, fault); err != nil && c.logger != nil {
		c.logger.Warn("Error sending response: %s\n", err)
	}
}

// serveRequests passes the requests from queue to handle, one at a time, in
// order, until ctx is done.
func (c *channelBroker) serveRequests(ctx context.Context, sc *uasc.SecureChannel, queue <-chan *uasc.MessageBody, handle requestHandler) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-queue:
			if ctx.Err() != nil {
				return
			}
			handle(ctx, sc, msg.RequestID, msg.Request())
		}
	}
}

// Close ends all secure channels and closes their transport connections,
// and registers no channel afterwards. It returns once the receive loop of
// every channel has returned.
//
// The server is the side that ends the channels here, so it cannot wait for
// the clients: Part 6 §7.1.4 has it release all resources allocated for a
// channel and §7.1.5 has it close the TransportConnection gracefully. A
// client that stays connected and idle would otherwise keep its channel,
// and Close, waiting until the timeout below.
//
// Nothing is sent before the close. CloseSecureChannel is a request of the
// client (Part 4 §5.6.3, Part 6 §7.1.4); the Error message is for protocol
// errors the server cannot recover from (Part 6 §7.1.5), and a server that
// stops has none.
// todo(fs): use ctx
func (c *channelBroker) Close() error {
	var err error
	c.mu.Lock()
	c.closed = true
	for _, end := range c.end {
		end()
	}
	c.mu.Unlock()

	// Wait for all goroutines to finish or timeout
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second): // todo(fs): magic number
		if c.logger != nil {
			c.logger.Error("CloseAll: timed out waiting for channels to exit")
		}
	}

	return err
}
