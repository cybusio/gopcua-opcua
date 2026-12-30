// Copyright 2018-2020 opcua authors. All rights reserved.
// Use of this source code is governed by a MIT-style license that can be
// found in the LICENSE file.

package server

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/schema"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uacp"
	"github.com/gopcua/opcua/uapolicy"
)

//go:generate go run ../cmd/predefined-nodes/main.go

const defaultListenAddr = "opc.tcp://localhost:0"

// predefinedNodeSet returns the parsed OPC UA NodeSet2 schema baked
// into the binary. The XML decode is ~3.5 MB and costs ~1.4 s under
// the race detector on a typical developer machine. Server.New is
// invoked at least once per server lifetime, and many process-local
// test harnesses (e.g. multi-agent integration tests) bring up
// multiple Servers in the same process; under those workloads the
// per-call decode dominates wall-clock.
//
// We parse the nodeset once per process and share the resulting
// pointer across all callers. Sharing is safe because Server.New /
// ImportNodeSet treat the returned structure as read-only after this
// point — see the lazy-mutation-free implementation in
// nodeset2_import.go. Do not mutate fields of the returned value.
var predefinedNodeSet = sync.OnceValue(func() *schema.UANodeSet {
	nodes := new(schema.UANodeSet)
	// xml.Unmarshal on a pre-compiled, known-good blob; error is
	// ignored to preserve the historical Server.New behavior.
	_ = xml.Unmarshal(schema.OpcUaNodeSet2, nodes)
	return nodes
})

// Server is a high-level OPC-UA Server
type Server struct {
	url string

	cfg *serverConfig

	mu         sync.Mutex
	status     *ua.ServerStatusDataType
	endpoints  []*ua.EndpointDescription
	namespaces []NameSpace

	l  *uacp.Listener
	cb *channelBroker
	sb *sessionBroker

	// hsMu guards hsCancel and hsClosed. Handshakes run on hsCtx, which
	// Close cancels; handshakes counts them so that Close can wait for
	// their connections to be closed.
	hsMu       sync.Mutex
	hsCtx      context.Context
	hsCancel   context.CancelFunc
	hsClosed   bool
	handshakes sync.WaitGroup

	// nextSecureChannelID uint32

	// Service Handlers are methods called to respond to service requests from clients
	// All services should have a method here.
	handlers map[uint16]Handler

	SubscriptionService  *SubscriptionService
	MonitoredItemService *MonitoredItemService
}

type serverConfig struct {
	privateKey     *rsa.PrivateKey
	certificate    []byte
	applicationURI string

	endpoints []string

	applicationName  string
	manufacturerName string
	productName      string
	softwareVersion  string

	// writeGuard, if set, is called before every write to a client
	// connection. Set with WriteGuard.
	writeGuard func() error

	enabledSec  []security
	enabledAuth []authMode

	// maxSessions is the cap on concurrent OPC UA sessions known to the
	// session broker. Zero means "no cap" (legacy gopcua behavior).
	// Enforced by SessionService.CreateSession before sessionBroker.NewSession.
	maxSessions int

	// maxConnections is the cap on concurrent UACP connections registered
	// with the channel broker. Zero means "no cap" (legacy gopcua behavior).
	// Enforced by Server.acceptAndRegister before registering the
	// freshly-accepted net.Conn.
	maxConnections int

	// resourcePath, when non-empty, is appended as the URL path component
	// to every configured endpoint after option processing. A leading '/'
	// is normalized; trailing '/' is stripped. The TCP listener does not
	// parse the path — the path only surfaces in EndpointURL strings
	// returned by GetEndpoints / CreateSession.
	resourcePath string
	// trustedClientCerts holds the DER-encoded X.509 certificates that
	// the server accepts as roots / pre-trusted leaves when validating
	// X.509 UserIdentityToken instances at ActivateSession time. An
	// empty list rejects every X.509 token. Append via TrustedClientCert.
	trustedClientCerts [][]byte

	// userIdentityFromCert is the optional hook that maps a validated
	// client certificate to a user identity string. When nil, the
	// default mapping is the Subject Common Name (CN). Installed via
	// UserIdentityFromCert.
	userIdentityFromCert func(*x509.Certificate) (string, error)

	cap ServerCapabilities

	logger Logger

	// handshakeTimeout bounds the UACP handshake of one connection, from
	// the accept to the Acknowledge. Set with HandshakeTimeout.
	handshakeTimeout time.Duration
}

var capabilities = ServerCapabilities{
	OperationalLimits: OperationalLimits{
		MaxNodesPerRead: 32,
	},
	MaxMonitoredItemsQueueSize: defaultMaxMonitoredItemsQueueSize,
	MaxNotificationsPerPublish: defaultMaxNotificationsPerPublish,
}

type ServerCapabilities struct {
	OperationalLimits OperationalLimits

	// MaxMonitoredItemsQueueSize is the largest queue size the server
	// grants to a data MonitoredItem (Part 5 §6.3.2). Set it with the
	// MaxMonitoredItemsQueueSize option.
	MaxMonitoredItemsQueueSize uint32

	// MaxNotificationsPerPublish is the largest number of notifications the
	// server sends in one Publish response, whatever the client allows.
	// Zero means no limit. Part 5 defines no standard capability for it, and
	// the server does not expose it in the address space. Set it with
	// the MaxNotificationsPerPublish option.
	MaxNotificationsPerPublish uint32

	// MaxSubscriptions is the largest number of Subscriptions the server
	// holds at a time, for all Sessions together. Zero means no limit.
	MaxSubscriptions uint32

	// MaxSubscriptionsPerSession is the largest number of Subscriptions one
	// Session holds at a time. Zero means no limit.
	MaxSubscriptionsPerSession uint32
}

type OperationalLimits struct {
	MaxNodesPerRead uint32
}

type authMode struct {
	tokenType ua.UserTokenType
}

type security struct {
	secPolicy string
	secMode   ua.MessageSecurityMode
}

// New returns an initialized OPC-UA server.
// Call Start() afterwards to begin listening and serving connections
func New(opts ...Option) *Server {
	cfg := &serverConfig{
		cap:              capabilities,
		applicationName:  "GOPCUA",               // override with the ServerName option
		manufacturerName: "The gopcua Team",      // override with the ManufacturerName option
		productName:      "gopcua OPC/UA Server", // override with the ProductName option
		softwareVersion:  "0.0.0-dev",            // override with the SoftwareVersion option
		handshakeTimeout: defaultHandshakeTimeout,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	// Append the configured resource path to every endpoint URL exactly
	// once. ResourcePath may be set before or after EndPoint() in the
	// option list — normalizing here makes the order irrelevant. Empty
	// string keeps legacy gopcua behavior.
	if cfg.resourcePath != "" {
		path := normalizeResourcePath(cfg.resourcePath)
		for i, ep := range cfg.endpoints {
			cfg.endpoints[i] = ep + path
		}
	}
	url := ""
	if len(cfg.endpoints) != 0 {
		url = cfg.endpoints[0]
	}

	s := &Server{
		url:      url,
		cfg:      cfg,
		cb:       newChannelBroker(cfg.logger, offeredSecurityPoliciesOf(cfg.enabledSec)),
		sb:       newSessionBroker(cfg.logger),
		handlers: make(map[uint16]Handler),
		namespaces: []NameSpace{
			NewNameSpace("http://opcfoundation.org/UA/"), // ns:0
		},
		status: &ua.ServerStatusDataType{
			StartTime:   time.Now(),
			CurrentTime: time.Now(),
			State:       ua.ServerStateSuspended,
			BuildInfo: &ua.BuildInfo{
				ProductURI:       "https://github.com/gopcua/opcua",
				ManufacturerName: cfg.manufacturerName,
				ProductName:      cfg.productName,
				SoftwareVersion:  "0.0.0-dev",
				BuildNumber:      "",
				BuildDate:        time.Time{},
			},
			SecondsTillShutdown: 0,
			ShutdownReason:      &ua.LocalizedText{},
		},
	}

	// init server address space
	//for _, n := range PredefinedNodes() {
	//s.namespaces[0].AddNode(n)
	//}

	// this nodeset is pre-compiled into the binary and contains a known set of nodes
	// so it should *always* work ok.
	//
	// Parsed once per process and shared across all
	// Server.New callers via sync.OnceValue. ImportNodeSet must not
	// mutate the returned structure (the implementation in
	// nodeset2_import.go was de-mutated to make this guarantee hold).
	nodes := predefinedNodeSet()

	n0, ok := s.namespaces[0].(*NodeNameSpace)
	n0.srv = s
	if !ok {
		// this should never happen because we just set namespace 0 to be a node namespace
		log.Panic("Namespace 0 is not a node namespace!")
	}
	s.ImportNodeSet(nodes)

	s.addServerNode(CurrentTimeNode())
	s.addServerNode(NamespacesNode(s))
	for _, n := range ServerStatusNodes(s, s.namespaces[0].Node(ua.NewNumericNodeID(0, id.Server))) {
		s.addServerNode(n)
	}
	for _, n := range ServerCapabilitiesNodes(s) {
		s.addServerNode(n)
	}

	return s
}

func (s *Server) Session(hdr *ua.RequestHeader) *session {
	return s.sb.Session(hdr.AuthenticationToken)
}

func (s *Server) Namespace(id int) (NameSpace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id < len(s.namespaces) {
		return s.namespaces[id], nil
	}
	return nil, fmt.Errorf("namespace %d not found", id)
}

func (s *Server) Namespaces() []NameSpace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.namespaces
}

func (s *Server) ChangeNotification(n *ua.NodeID) {
	s.MonitoredItemService.ChangeNotification(n)
}

// for now, the address space of the server is split up into namespaces.
// this means that when we look up a node, we need to ask the specific namespace
// it belongs to for it instead of just a general lookup by ID
//
// the refRoot and refObjects flags can be used to automatically add a reference to the new Namespaces
// root or objects object respectively to the namespace 0
func (s *Server) AddNamespace(ns NameSpace) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx := slices.Index(s.namespaces, ns); idx >= 0 {
		return idx
	}
	ns.SetID(uint16(len(s.namespaces)))
	s.namespaces = append(s.namespaces, ns)

	if ns.ID() == 0 {
		return 0

	}

	return len(s.namespaces) - 1
}

func (s *Server) Endpoints() []*ua.EndpointDescription {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.endpoints)
}

// Status returns the current server status.
func (s *Server) Status() *ua.ServerStatusDataType {
	status := new(ua.ServerStatusDataType)
	s.mu.Lock()
	*status = *s.status
	s.mu.Unlock()
	status.CurrentTime = time.Now()
	return status
}

// URLs returns opc endpoint that the server is listening on.
func (s *Server) URLs() []string {
	return s.cfg.endpoints
}

// Start initializes and starts a Server listening on addr
// If s was not initialized with NewServer(), addr defaults
// to localhost:0 to let the OS select a random port
func (s *Server) Start(ctx context.Context) error {
	var err error

	if len(s.cfg.endpoints) == 0 {
		return fmt.Errorf("cannot start server: no endpoints defined")
	}

	// Register all service handlers
	s.initHandlers()

	if s.url == "" {
		s.url = defaultListenAddr
	}
	s.l, err = uacp.Listen(ctx, s.url, nil)
	if err != nil {
		return err
	}
	s.l.SetWriteGuard(s.cfg.writeGuard)
	log.Printf("Started listening on %v", s.URLs())

	s.initEndpoints()
	s.setServerState(ua.ServerStateRunning)

	if s.cb == nil {
		s.cb = newChannelBroker(s.cfg.logger, offeredSecurityPoliciesOf(s.cfg.enabledSec))
	}

	s.hsMu.Lock()
	s.hsCtx, s.hsCancel = context.WithCancel(ctx)
	s.hsClosed = false
	s.hsMu.Unlock()

	go s.acceptAndRegister(ctx, s.l)

	return nil
}

func (s *Server) setServerState(state ua.ServerState) {
	s.mu.Lock()
	s.status.State = state
	s.mu.Unlock()
}

// Close gracefully shuts the server down by closing all open connections,
// and stops listening on all endpoints
func (s *Server) Close() error {
	s.setServerState(ua.ServerStateShutdown)

	// End the handshakes: their connections are closed, and no Hello is
	// acknowledged from here on.
	s.hsMu.Lock()
	s.hsClosed = true
	if s.hsCancel != nil {
		s.hsCancel()
	}
	s.hsMu.Unlock()

	// Close the listener, preventing new sessions from starting
	if s.l != nil {
		s.l.Close()
	}
	s.handshakes.Wait()

	// Shut down all secure channels and UACP connections
	return s.cb.Close()
}

// defaultHandshakeTimeout bounds the UACP handshake of one connection unless
// HandshakeTimeout sets another period. A client sends Hello right after
// connecting, so this only ends connections that never will.
const defaultHandshakeTimeout = 10 * time.Second

// acceptAndRegister accepts connections until the listener is closed.
//
// Each handshake runs in its own goroutine. Run inline, one client that
// connected and never sent Hello stopped every later client from connecting,
// and one failed handshake (a client reset before its Hello arrived surfaces as
// a *net.OpError) was taken for a closed socket and ended the loop for good.
func (s *Server) acceptAndRegister(ctx context.Context, l *uacp.Listener) {
	var backoff time.Duration
	for ctx.Err() == nil {
		c, err := l.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Running out of file descriptors and the like: back off as
			// net/http does, so a persistent error does not spin.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			if s.cfg.logger != nil {
				s.cfg.logger.Error("error accepting connection: %s; retrying in %s", err, backoff)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		if !s.addHandshake() {
			// Close has begun.
			c.Close()
			return
		}
		go s.handshakeAndRegister(ctx, l, c)
	}
}

// addHandshake counts a handshake about to start. It reports false once Close
// has begun.
func (s *Server) addHandshake() bool {
	s.hsMu.Lock()
	defer s.hsMu.Unlock()
	if s.hsClosed {
		return false
	}
	s.handshakes.Add(1)
	return true
}

// handshake completes the UACP handshake on c, which addHandshake counted.
func (s *Server) handshake(l *uacp.Listener, c *net.TCPConn) (*uacp.Conn, error) {
	defer s.handshakes.Done()
	return l.HandshakeContext(s.hsCtx, c, s.cfg.handshakeTimeout)
}

// handshakeAndRegister completes the UACP handshake on c and hands the
// connection to the channel broker.
func (s *Server) handshakeAndRegister(ctx context.Context, l *uacp.Listener, c *net.TCPConn) {
	conn, err := s.handshake(l, c)
	if err != nil {
		// A handshake ended by Close is not a failure of the client.
		if s.cfg.logger != nil && s.hsCtx.Err() == nil {
			s.cfg.logger.Warn("handshake with %s failed: %s", c.RemoteAddr(), err)
		}
		return
	}

	// Enforce the maxConnections cap before handing the
	// freshly-accepted connection to the channel broker. The
	// channel broker's `s` map is the authoritative count of
	// live secure-channel connections; we read its length under
	// its own RWMutex to avoid racing with RegisterConn or
	// connection teardown. A zero cap disables the check
	// (legacy gopcua behavior).
	if s.cfg.maxConnections > 0 {
		s.cb.mu.RLock()
		count := len(s.cb.s)
		s.cb.mu.RUnlock()
		if count >= s.cfg.maxConnections {
			if s.cfg.logger != nil {
				s.cfg.logger.Warn("rejecting connection from %s: maxConnections (%d) reached", conn.RemoteAddr(), s.cfg.maxConnections)
			}
			_ = conn.Close()
			return
		}
	}
	if s.cfg.logger != nil {
		s.cfg.logger.Info("registered connection: %s", conn.RemoteAddr())
	}
	s.cb.RegisterConn(ctx, conn, s.cfg.certificate, s.cfg.privateKey, s.handleService)
}

// initEndpoints builds the endpoint list from the server's configuration
func (s *Server) initEndpoints() {
	var endpoints []*ua.EndpointDescription

	// A UserName or Certificate token's secret is protected by the
	// SecurityPolicy named in its UserTokenPolicy, which Part 4 §7.36.4
	// applies independently of the secure channel's policy. Where the
	// server has a non-None policy configured, that policy is the one to
	// advertise for such tokens, and the SecurityPolicy#None variant is
	// deliberately withheld below: it would ask the client to send the
	// secret unprotected when a protected option exists.
	//
	// Where the server has no other policy configured, withholding it
	// instead leaves the endpoint advertising no non-Anonymous
	// UserTokenPolicy at all, so a server configured for UserName
	// authentication cannot be authenticated against — Part 4 §5.6.3
	// requires the client to pick a policy from this list. Honour the
	// configuration in that case.
	hasSecurePolicy := false
	for _, sec := range s.cfg.enabledSec {
		if sec.secPolicy != ua.SecurityPolicyURINone {
			hasSecurePolicy = true
			break
		}
	}

	for _, sec := range s.cfg.enabledSec {
		for _, url := range s.cfg.endpoints {
			secLevel := uapolicy.SecurityLevel(sec.secPolicy, sec.secMode)

			ep := &ua.EndpointDescription{
				EndpointURL:   url, // todo: be able to listen on multiple adapters
				SecurityLevel: secLevel,
				Server: &ua.ApplicationDescription{
					ApplicationURI: s.cfg.applicationURI,
					ProductURI:     "urn:github.com:gopcua:server",
					ApplicationName: &ua.LocalizedText{
						EncodingMask: ua.LocalizedTextText,
						Text:         s.cfg.applicationName,
					},
					ApplicationType:     ua.ApplicationTypeServer,
					GatewayServerURI:    "",
					DiscoveryProfileURI: "",
					DiscoveryURLs:       s.URLs(),
				},
				ServerCertificate:   s.cfg.certificate,
				SecurityMode:        sec.secMode,
				SecurityPolicyURI:   sec.secPolicy,
				TransportProfileURI: "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary",
			}

			for _, auth := range s.cfg.enabledAuth {
				for _, authSec := range s.cfg.enabledSec {
					if auth.tokenType == ua.UserTokenTypeAnonymous {
						authSec.secPolicy = "http://opcfoundation.org/UA/SecurityPolicy#None"
					}

					if auth.tokenType != ua.UserTokenTypeAnonymous && authSec.secPolicy == ua.SecurityPolicyURINone && hasSecurePolicy {
						continue
					}

					policyID := strings.ToLower(
						strings.TrimPrefix(auth.tokenType.String(), "UserTokenType") +
							"_" +
							strings.TrimPrefix(authSec.secPolicy, "http://opcfoundation.org/UA/SecurityPolicy#"),
					)

					var dup bool
					for _, uit := range ep.UserIdentityTokens {
						if uit.PolicyID == policyID {
							dup = true
							break
						}
					}

					if dup {
						continue
					}
					tok := &ua.UserTokenPolicy{
						PolicyID:          policyID,
						TokenType:         auth.tokenType,
						IssuedTokenType:   "",
						IssuerEndpointURL: "",
						SecurityPolicyURI: authSec.secPolicy,
					}

					ep.UserIdentityTokens = append(ep.UserIdentityTokens, tok)
				}
			}
			endpoints = append(endpoints, ep)
		}
	}

	s.mu.Lock()
	s.endpoints = endpoints
	s.mu.Unlock()
}

func (s *Server) Node(nid *ua.NodeID) *Node {
	ns := int(nid.Namespace())
	if ns < len(s.namespaces) {
		return s.namespaces[ns].Node(nid)
	}
	return nil
}

// normalizeResourcePath returns the canonical URL-path form for the
// configured ResourcePath: exactly one leading '/', no trailing '/'.
// An input that already begins with '/' is not double-slashed; an empty
// input returns "" so callers can no-op.
func normalizeResourcePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	// Collapse any run of leading slashes to exactly one.
	for strings.HasPrefix(p, "//") {
		p = p[1:]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for strings.HasSuffix(p, "/") && len(p) > 1 {
		p = p[:len(p)-1]
	}
	return p
}
