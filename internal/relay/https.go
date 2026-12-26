package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

// A fresh connection prevents net/http from retrying a GET on a stale connection.
var upstream = &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second}

var ErrDispatch = errors.New("upstream outcome unknown")

// Response exposes only the provider status and an optional successful body.
// Never return the original response: its Request includes the upstream bearer.
type Response struct {
	Status      int
	ContentType string
	Body        io.ReadCloser
}

type stream struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (s *stream) Close() error {
	defer s.cancel()
	return s.ReadCloser.Close()
}

// API sends one authorized operation. Callers must close any non-nil Body.
func API(ctx context.Context, endpoint *url.URL, method, bearer string, body []byte, fixed bool) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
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
		cancel()
		return Response{}, ErrDispatch
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || (fixed && resp.StatusCode != http.StatusOK) {
		// Upstream diagnostics may echo credentials. Return only the status code.
		cancel()
		resp.Body.Close()
		status := resp.StatusCode
		if status < 200 {
			status = http.StatusBadGateway
		}
		return Response{Status: status}, nil
	}
	// Keep the timeout active through the last read, not just receipt of headers.
	return Response{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Body: &stream{resp.Body, cancel}}, nil
}
