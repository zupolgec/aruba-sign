package app

import (
	"context"
	"encoding/asn1"
	"errors"
	"testing"
)

// A TSA that may have issued a mark without us reading it is an unknown
// outcome (exit 4); only an explicit refusal is a plain failure.
func TestTSAOutcomes(t *testing.T) {
	ctx := context.Background()
	p := pki(t, true)
	good := mockTSA(t, p)
	lost := TSAClient{Request: func(ctx context.Context, b []byte) ([]byte, error) {
		return nil, fail(4, "no_response", "servizio di verifica/marca senza risposta; nessun retry")
	}}
	empty := TSAClient{Request: func(ctx context.Context, b []byte) ([]byte, error) { return []byte{}, nil }}
	truncated := TSAClient{Request: func(ctx context.Context, b []byte) ([]byte, error) {
		reply, e := good.Request(ctx, b)
		return reply[:len(reply)/2], e
	}}
	refused := TSAClient{Request: func(ctx context.Context, b []byte) ([]byte, error) {
		return asn1.Marshal(struct{ Status struct{ Value int } }{Status: struct{ Value int }{2}})
	}}
	for name, tc := range map[string]struct {
		tsa  TSAClient
		code int
	}{"lost": {lost, 4}, "empty": {empty, 4}, "truncated": {truncated, 4}, "refused": {refused, 5}} {
		_, e := tc.tsa.Token(ctx, []byte("data"))
		if ExitCode(e) != tc.code || tc.code == 4 && !remoteOutcomeUnknown(e) {
			t.Errorf("%s token: %v (exit %d)", name, e, ExitCode(e))
		}
		// The PDF engine talks to the TSA through a local bridge: the reason
		// must survive it.
		_, e = pdfTimestamp(ctx, testPDF(), tc.tsa)
		if ExitCode(e) != tc.code || tc.code == 4 && !remoteOutcomeUnknown(e) {
			t.Errorf("%s PAdES: %v (exit %d)", name, e, ExitCode(e))
		}
	}
	var refusal *Error
	if _, e := publicRequest(ctx, "https://127.0.0.1/tsa", "POST", nil, "", "", "", ""); !errors.As(e, &refusal) || refusal.Kind != "network" {
		t.Fatal("a refused private address must stay a local refusal, not an unknown outcome:", e)
	}
}
