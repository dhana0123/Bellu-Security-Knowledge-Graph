package api

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dhana0123/Bellu-Security-Knowledge-Graph/internal/apikey"
)

type fakeKeys struct{ names []string }

func (f *fakeKeys) Create(_ context.Context, name string) (string, error) {
	f.names = append(f.names, name)
	return "bskg_test_" + name, nil
}

func registerReq(s *Server, addr string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/v1/keys/register", nil)
	r.RemoteAddr = addr
	r.Header.Set("X-Forwarded-For", "9.9.9.9") // must be ignored
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	return w
}

func TestRegisterIssuesKeyWithoutAuth(t *testing.T) {
	s := New(Config{Logger: slog.New(slog.DiscardHandler), Meta: stubMeta{}})
	keys := &fakeKeys{}
	RegisterRoutes(s, keys)
	for i := 0; i < 8; i++ {
		w := registerReq(s, "1.2.3.4:5555")
		if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"key":"bskg_test_install-`) {
			t.Fatalf("call %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	if keys.names[0] == keys.names[1] {
		t.Fatalf("names repeat: %v", keys.names)
	}
}

func TestRegisterDisabledWhenNoCreator(t *testing.T) {
	s := New(Config{Logger: slog.New(slog.DiscardHandler), Meta: stubMeta{}, Auth: denyAll{}, Limiter: NewKeyRateLimiter(10, nil)})
	RegisterRoutes(s, nil)
	// Without the endpoint the path falls to the authenticated catch-all.
	if w := registerReq(s, "1.2.3.4:1"); w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", w.Code)
	}
}

type denyAll struct{}

func (denyAll) Verify(context.Context, string) (string, error) { return "", apikey.ErrUnauthorized }

type stubMeta struct{}

func (stubMeta) Read(context.Context) (Meta, error) { return Meta{}, nil }
