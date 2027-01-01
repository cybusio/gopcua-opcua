package server

import (
	"crypto/rand"
	"log"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uasc"
)

const (
	sessionTimeoutMin     = 100 * time.Millisecond
	sessionTimeoutMax     = 1 * time.Hour
	sessionTimeoutDefault = 60 * time.Second

	sessionNonceLength = 32
)

// SessionService implements the Session Service Set.
//
// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.6
type SessionService struct {
	srv *Server
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.6.2
func (s *SessionService) CreateSession(sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	if s.srv.cfg.logger != nil {
		s.srv.cfg.logger.Debug("Handling %T", r)
	}

	req, err := safeReq[*ua.CreateSessionRequest](r)
	if err != nil {
		return nil, err
	}

	// Enforce the maxSessions cap before allocating a new session in
	// the broker. Zero disables the cap (legacy gopcua behavior). The
	// session broker holds its own mutex; read the count under it.
	if s.srv.cfg.maxSessions > 0 {
		s.srv.sb.mu.Lock()
		full := len(s.srv.sb.s) >= s.srv.cfg.maxSessions
		s.srv.sb.mu.Unlock()
		if full {
			if s.srv.cfg.logger != nil {
				s.srv.cfg.logger.Warn("rejecting CreateSession: maxSessions (%d) reached", s.srv.cfg.maxSessions)
			}
			return nil, ua.StatusBadTooManySessions
		}
	}

	// New session
	//
	// Its endpoint descriptions are obtained before it is allocated, so a
	// failing or panicking GetEndpoints handler leaves no Session behind.
	endpoints, err := s.serverEndpoints(sc, req, reqID)
	if err != nil {
		return nil, err
	}
	sess := s.srv.sb.NewSession()

	// Ensure session timeout is reasonable
	sess.cfg.sessionTimeout = time.Duration(req.RequestedSessionTimeout) * time.Millisecond
	if sess.cfg.sessionTimeout > sessionTimeoutMax || sess.cfg.sessionTimeout < sessionTimeoutMin {
		sess.cfg.sessionTimeout = sessionTimeoutDefault
	}

	nonce := make([]byte, sessionNonceLength)
	if _, err := rand.Read(nonce); err != nil {
		log.Printf("error creating session nonce")
		return nil, ua.StatusBadInternalError
	}
	sess.mu.Lock()
	sess.serverNonce = nonce
	sess.remoteCertificate = req.ClientCertificate
	sess.mu.Unlock()

	sig, alg, err := sc.NewSessionSignature(req.ClientCertificate, req.ClientNonce)
	if err != nil {
		log.Printf("error creating session signature")
		return nil, ua.StatusBadInternalError
	}

	response := &ua.CreateSessionResponse{
		ResponseHeader:        responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		SessionID:             sess.ID,
		AuthenticationToken:   sess.AuthTokenID,
		RevisedSessionTimeout: float64(sess.cfg.sessionTimeout / time.Millisecond),
		MaxRequestMessageSize: 0, // Not used
		ServerSignature: &ua.SignatureData{
			Signature: sig,
			Algorithm: alg,
		},
		ServerCertificate: s.srv.cfg.certificate,
		ServerNonce:       nonce,
		ServerEndpoints:   endpoints,
	}

	return response, nil
}

// serverEndpoints returns the EndpointDescriptions for the serverEndpoints
// field of the CreateSession response.
//
// A Client that selected its security options from GetEndpoints verifies
// serverEndpoints against that list and closes the Session if they differ
// (Part 4 v1.05.07 §5.7.2.1 and §5.7.2.2; §5.6.2 in earlier 1.05
// editions). Both lists must therefore describe the endpoints identically.
// They are taken from the GetEndpoints handler, the default one or a
// replacement installed with RegisterHandler, asked with the EndpointUrl of
// the CreateSession request.
func (s *SessionService) serverEndpoints(sc *uasc.SecureChannel, req *ua.CreateSessionRequest, reqID uint32) ([]*ua.EndpointDescription, error) {
	h, ok := s.srv.handlers[id.GetEndpointsRequest_Encoding_DefaultBinary]
	if !ok {
		h = (&DiscoveryService{s.srv}).GetEndpoints
	}
	hdr := &ua.RequestHeader{}
	if req.RequestHeader != nil {
		*hdr = *req.RequestHeader
	}
	resp, err := h(sc, &ua.GetEndpointsRequest{
		RequestHeader: hdr,
		EndpointURL:   req.EndpointURL,
	}, reqID)
	if err != nil {
		return nil, err
	}
	gr, ok := resp.(*ua.GetEndpointsResponse)
	if !ok {
		if s.srv.cfg.logger != nil {
			s.srv.cfg.logger.Warn("GetEndpoints handler returned %T, want *ua.GetEndpointsResponse", resp)
		}
		return nil, ua.StatusBadInternalError
	}
	// A ServiceResult with Bad severity (top bit set) is a failure even
	// when it arrives in a GetEndpointsResponse.
	if gr.ResponseHeader != nil && uint32(gr.ResponseHeader.ServiceResult)&0x80000000 != 0 {
		return nil, gr.ResponseHeader.ServiceResult
	}
	return gr.Endpoints, nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.6.3
func (s *SessionService) ActivateSession(sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	if s.srv.cfg.logger != nil {
		s.srv.cfg.logger.Debug("Handling %T", r)
	}

	req, err := safeReq[*ua.ActivateSessionRequest](r)
	if err != nil {
		return nil, err
	}

	sess := s.srv.sb.Session(req.RequestHeader.AuthenticationToken)
	if sess == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}

	// The client signature is checked against the last nonce issued for the
	// Session, which the new one then replaces. Activations of the Session
	// from different secure channels take turns.
	sess.mu.Lock()
	defer sess.mu.Unlock()

	err = sc.VerifySessionSignature(sess.remoteCertificate, sess.serverNonce, req.ClientSignature.Signature)
	if err != nil {
		if s.srv.cfg.logger != nil {
			s.srv.cfg.logger.Warn("error verifying session signature with nonce: %s", err)
		}
		return nil, ua.StatusBadSecurityChecksFailed
	}

	// Validate the presented UserIdentityToken before issuing a fresh
	// ServerNonce (OPC UA Part 4 §5.6.3). Only the X.509 token path is
	// validated here; the Anonymous / UserName / nil-token paths are
	// left unchanged so consumers that override ActivateSession via
	// RegisterHandler keep working.
	if req.UserIdentityToken != nil {
		if tok, ok := req.UserIdentityToken.Value.(*ua.X509IdentityToken); ok {
			_, identity, vErr := ValidateX509IdentityToken(
				s.srv,
				tok,
				req.UserTokenSignature,
				s.srv.cfg.certificate,
				sess.serverNonce,
			)
			if vErr != nil {
				if s.srv.cfg.logger != nil {
					s.srv.cfg.logger.Warn("rejecting X.509 UserIdentityToken: %s", vErr)
				}
				if status, ok := X509TokenStatusFromError(vErr); ok {
					return nil, status
				}
				return nil, ua.StatusBadIdentityTokenRejected
			}
			sess.userIdentity = identity
		}
		// Anonymous / UserName / IssuedToken: keep legacy behavior.
		// Consumers that need to validate those override
		// ActivateSession via RegisterHandler.
	}

	nonce := make([]byte, sessionNonceLength)
	if _, err := rand.Read(nonce); err != nil {
		log.Printf("error creating session nonce")
		return nil, ua.StatusBadInternalError
	}
	sess.serverNonce = nonce

	response := &ua.ActivateSessionResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
		ServerNonce:    nonce,
		// Results:         []ua.StatusCode{},
		// DiagnosticInfos: []*ua.DiagnosticInfo{},
	}

	return response, nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.6.4
func (s *SessionService) CloseSession(sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	if s.srv.cfg.logger != nil {
		s.srv.cfg.logger.Debug("Handling %T", r)
	}

	req, err := safeReq[*ua.CloseSessionRequest](r)
	if err != nil {
		return nil, err
	}

	// OPC 10000-4 §5.7.4.2 Table 19: with deleteSubscriptions set the
	// server deletes every subscription the closing session owns, so the
	// session must be looked up before the broker drops it. Without the
	// flag the subscriptions stay, and they expire on their own lifetime.
	sess := s.srv.Session(req.RequestHeader)

	err = s.srv.sb.Close(req.RequestHeader.AuthenticationToken)
	if err != nil {
		return nil, ua.StatusBadSessionIDInvalid
	}

	// OPC 10000-4 §5.7.4.1: the close answers every request the session
	// still holds with Bad_SessionClosed - the Publishes queued while it
	// lived would otherwise wait on subscriptions that no longer answer.
	s.srv.SubscriptionService.answerOutstandingPublishes(sess)

	if req.DeleteSubscriptions {
		s.srv.SubscriptionService.DeleteSessionSubscriptions(req.RequestHeader.AuthenticationToken)
	}

	response := &ua.CloseSessionResponse{
		ResponseHeader: responseHeader(req.RequestHeader.RequestHandle, ua.StatusOK),
	}

	return response, nil
}

// https://reference.opcfoundation.org/Core/Part4/v105/docs/5.6.5
func (s *SessionService) Cancel(sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
	if s.srv.cfg.logger != nil {
		s.srv.cfg.logger.Debug("Handling %T", r)
	}

	req, err := safeReq[*ua.CancelRequest](r)
	if err != nil {
		return nil, err
	}
	return serviceUnsupported(req.RequestHeader), nil
}
