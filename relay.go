package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

func relay(path, endpoint, clientToken, bearer string) (http.Handler, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS endpoint without user info or fragment")
	}
	if !bearerToken.MatchString(bearer) || bearer == clientToken {
		return nil, errors.New("set CLAVIGO_UPSTREAM_TOKEN to a separate bearer token")
	}
	transport := &http.Transport{DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+clientToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || r.RequestURI != path || r.ContentLength != 0 || r.Header.Get("Upgrade") != "" {
			http.NotFound(w, r)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		// The client supplies neither the destination nor any upstream headers.
		req := &http.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)}
		req.Header.Set("Authorization", "Bearer "+bearer)
		// RoundTrip never follows redirects. Even a same-host redirect is outside the grant.
		resp, err := transport.RoundTrip(req.WithContext(ctx))
		if err != nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			// Upstream diagnostics may echo credentials. Return only the status code.
			if resp.StatusCode < 200 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(resp.StatusCode)
			return
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		if _, err := io.Copy(w, resp.Body); err != nil {
			panic(http.ErrAbortHandler) // Don't report a truncated body as a complete response.
		}
	}), nil
}
