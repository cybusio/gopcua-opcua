package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"github.com/gopcua/opcua/uasc"
)

// OPC 10000-4 §5.7.3.1: a Session is usable once ActivateSession succeeded. An
// application that answers ActivateSession with a handler of its own activates
// the Session with its answer.
func TestRegisteredActivateSessionHandlerActivatesTheSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	port := freePort(t)
	srv := New(
		EndPoint("127.0.0.1", port),
		EnableSecurity("None", ua.MessageSecurityModeNone),
		EnableAuthMode(ua.UserTokenTypeAnonymous),
	)
	ns := NewNodeNameSpace(srv, "test")
	node := ns.AddNewVariableNode("ok", int32(1))
	ns.Objects().AddRef(node, RefTypeIDHasComponent, true)

	var calls atomic.Int32
	srv.RegisterHandler(id.ActivateSessionRequest_Encoding_DefaultBinary, func(_ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		calls.Add(1)
		nonce := make([]byte, 32)
		_, _ = rand.Read(nonce)
		return &ua.ActivateSessionResponse{
			ResponseHeader: responseHeader(r.Header().RequestHandle, ua.StatusOK),
			ServerNonce:    nonce,
		}, nil
	})

	srvCtx, stop := context.WithCancel(context.Background())
	require.NoError(t, srv.Start(srvCtx))
	t.Cleanup(func() {
		stop()
		srv.Close()
	})

	c := connect(t, ctx, fmt.Sprintf("opc.tcp://127.0.0.1:%d", port))
	requireReadsOK(t, ctx, c, node.ID())
	require.EqualValues(t, 1, calls.Load(), "the registered handler must have answered ActivateSession")
}

// Only a Good ActivateSessionResponse to an ActivateSession request activates
// the Session the request names.
func TestMarkActivatedNeedsAGoodActivateSessionResponse(t *testing.T) {
	good := &ua.ActivateSessionResponse{ResponseHeader: responseHeader(1, ua.StatusOK)}

	for _, tt := range []struct {
		name string
		req  func(token *ua.NodeID) ua.Request
		resp ua.Response
		want error
	}{
		{"good", activateRequest, good, nil},
		{"bad service result", activateRequest, &ua.ActivateSessionResponse{ResponseHeader: responseHeader(1, ua.StatusBadUserAccessDenied)}, ua.StatusBadSessionNotActivated},
		{"no response header", activateRequest, &ua.ActivateSessionResponse{}, ua.StatusBadSessionNotActivated},
		{"service fault", activateRequest, &ua.ServiceFault{ResponseHeader: responseHeader(1, ua.StatusBadUserAccessDenied)}, ua.StatusBadSessionNotActivated},
		{"no response", activateRequest, nil, ua.StatusBadSessionNotActivated},
		{"another service", func(token *ua.NodeID) ua.Request {
			return &ua.ReadRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}}
		}, good, ua.StatusBadSessionNotActivated},
		{"another session", func(*ua.NodeID) ua.Request {
			return activateRequest(ua.NewByteStringNodeID(0, []byte("unknown")))
		}, good, ua.StatusBadSessionNotActivated},
		{"no request header", func(*ua.NodeID) ua.Request { return &ua.ActivateSessionRequest{} }, good, ua.StatusBadSessionNotActivated},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := New(EndPoint("127.0.0.1", 0))
			sess := srv.sb.NewSession()

			srv.markActivated(tt.req(sess.AuthTokenID), tt.resp)

			err := srv.sessionGate(id.ReadRequest_Encoding_DefaultBinary, &ua.ReadRequest{
				RequestHeader: &ua.RequestHeader{AuthenticationToken: sess.AuthTokenID},
			})
			require.Equal(t, tt.want, err)
		})
	}
}

func activateRequest(token *ua.NodeID) ua.Request {
	return &ua.ActivateSessionRequest{RequestHeader: &ua.RequestHeader{AuthenticationToken: token}}
}
