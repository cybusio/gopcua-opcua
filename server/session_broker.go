package server

import (
	"crypto/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/gopcua/opcua/ua"
)

type session struct {
	cfg sessionConfig

	// mu guards serverNonce and remoteCertificate. A Session may be
	// activated from several secure channels at the same time (Part 4
	// §5.6.3), whose requests are handled concurrently.
	mu sync.Mutex

	ID                *ua.NodeID
	AuthTokenID       *ua.NodeID
	serverNonce       []byte
	remoteCertificate []byte

	// activated is set by handleService (service_handlers.go) when an
	// ActivateSession for the session succeeds; until then sessionGate
	// refuses the services that need a session.
	activated atomic.Bool

	// userIdentity is the resolved user identity string set at
	// ActivateSession time when the client presents an
	// UserTokenTypeCertificate token. Empty for Anonymous and for
	// UserName tokens (the consuming application owns username
	// resolution for the latter).
	userIdentity string

	PublishRequests chan PubReq
}

// UserIdentity returns the resolved user identity string set at
// ActivateSession time (from a successfully-validated X.509
// UserIdentityToken). Returns "" for sessions activated under
// Anonymous, UserName, or where ActivateSession has not run yet.
func (s *session) UserIdentity() string {
	if s == nil {
		return ""
	}
	return s.userIdentity
}

type sessionConfig struct {
	sessionTimeout time.Duration
}

type sessionBroker struct {
	// mu protects concurrent modification of s
	mu sync.Mutex

	// s contains all sessions watched by the session broker
	s      map[string]*session
	logger Logger
}

func newSessionBroker(logger Logger) *sessionBroker {
	return &sessionBroker{
		s:      make(map[string]*session),
		logger: logger,
	}
}

func (sb *sessionBroker) NewSession() *session {
	s := &session{
		ID:              ua.NewGUIDNodeID(1, uuid.New().String()),
		PublishRequests: make(chan PubReq, 100),
	}

	sb.mu.Lock()
	defer sb.mu.Unlock()

	// The AuthenticationToken is a random 32-byte ByteString NodeID,
	// the secret session identifier OPC 10000-4 §7.35 describes;
	// rand.Read never fails. Re-draw while a live session holds the
	// token: a repeated token would silently replace the earlier
	// session in the map.
	for {
		b := make([]byte, 32)
		rand.Read(b)
		s.AuthTokenID = ua.NewByteStringNodeID(0, b)
		if _, live := sb.s[s.AuthTokenID.String()]; !live {
			break
		}
	}
	sb.s[s.AuthTokenID.String()] = s

	return s
}

func (sb *sessionBroker) Close(authToken *ua.NodeID) error {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.s[authToken.String()] == nil {
		if sb.logger != nil {
			sb.logger.Warn("sessionBroker.Close: error looking up session %v", authToken)
		}
		return ua.StatusBadSessionIDInvalid
	}
	delete(sb.s, authToken.String())

	return nil
}

func (sb *sessionBroker) Session(authToken *ua.NodeID) *session {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	s := sb.s[authToken.String()]
	if s == nil {
		if sb.logger != nil {
			sb.logger.Warn("sessionBroker.Session: error looking up session %v", authToken)
		}
	}

	return s
}
