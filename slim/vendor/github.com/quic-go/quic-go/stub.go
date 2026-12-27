// Package quic is a stand-in: DNSGuard never uses HTTP/3.
package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
)

type Config struct{}

type Conn struct{}

func (*Conn) Context() context.Context { return context.Background() }

func DialEarly(context.Context, net.PacketConn, net.Addr, *tls.Config, *Config) (*Conn, error) {
	return nil, errors.New("HTTP/3 is not included in this build")
}
