package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/dhana0123/Bellu-Security-Knowledge-Graph/internal/apikey"
)

// KeyCreator creates a named API key and returns the plaintext key once.
// *apikey.Store implements it.
type KeyCreator interface {
	Create(ctx context.Context, name string) (string, error)
}

// RegisterRoutes adds the public POST /v1/keys/register endpoint. It needs no
// API key: it issues one key named "install-<random>" per call. Requests are
// limited per client address (the TCP peer, never a forwarded header) and in
// total. A nil keys disables the route (it answers 404).
func RegisterRoutes(s *Server, keys KeyCreator) {
	if keys == nil {
		return
	}
	const pattern = "POST /v1/keys/register"
	s.routes = append(s.routes, pattern)
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if s.pending(r.Context()) {
			s.WriteError(w, r, http.StatusServiceUnavailable, ErrorBody{Code: "migrating", Message: "schema migrations are pending"})
			return
		}
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			s.WriteError(w, r, http.StatusInternalServerError, ErrorBody{Code: "internal", Message: "internal error"})
			return
		}
		name := "install-" + hex.EncodeToString(b[:])
		key, err := keys.Create(r.Context(), name)
		if err != nil {
			if errors.Is(err, apikey.ErrDuplicateName) {
				s.WriteError(w, r, http.StatusConflict, ErrorBody{Code: "conflict", Message: "retry the request"})
				return
			}
			s.WriteGraphError(w, r, err)
			return
		}
		s.WriteJSON(w, r, http.StatusCreated, map[string]any{"name": name, "key": key})
	})
}
