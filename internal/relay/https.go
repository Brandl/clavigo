package relay

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"time"
)

// A fresh connection prevents net/http from retrying a GET on a stale connection.
var upstream = &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second}

func GET(endpoint *url.URL, w http.ResponseWriter, r *http.Request, bearer string) {
	forward(endpoint, w, r, bearer, http.MethodGet, nil, false)
}

func API(endpoint *url.URL, w http.ResponseWriter, r *http.Request, bearer string, body []byte) {
	forward(endpoint, w, r, bearer, r.Method, body, true)
}

func forward(endpoint *url.URL, w http.ResponseWriter, r *http.Request, bearer, method string, body []byte, api bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	req := &http.Request{Method: method, URL: endpoint, Header: make(http.Header)}
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	// RoundTrip never follows redirects. Even a same-host redirect is outside the grant.
	resp, err := upstream.RoundTrip(req.WithContext(ctx))
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || (!api && resp.StatusCode != http.StatusOK) {
		// Upstream diagnostics may echo credentials. Return only the status code.
		if resp.StatusCode < 200 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(resp.StatusCode)
		return
	}
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		panic(http.ErrAbortHandler) // Don't report a truncated body as a complete response.
	}
}
