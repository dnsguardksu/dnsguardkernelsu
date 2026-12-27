// Package http3 is a stand-in: DNSGuard never uses HTTP/3.
package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"

	"github.com/quic-go/quic-go"
)

type Transport struct {
	TLSClientConfig        *tls.Config
	Dial                   func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error)
	DisableCompression     bool
	MaxResponseHeaderBytes int
}

func (*Transport) CloseIdleConnections() {}

func (*Transport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("HTTP/3 is not included in this build")
}
