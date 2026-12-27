package main

// Stand-in: the DNSCrypt protocol is left out. DNSGuard only talks to DoH servers.

import "errors"

const (
	NonceSize        = 24
	HalfNonceSize    = NonceSize / 2
	TagSize          = 16
	PublicKeySize    = 32
	QueryOverhead    = ClientMagicLen + PublicKeySize + HalfNonceSize + TagSize
	ResponseOverhead = len(ServerMagic) + NonceSize + TagSize
)

var errNoDNSCrypt = errors.New("only DoH servers are supported by this build")

func (proxy *Proxy) recomputeServerSharedKeyLocked(*ServerInfo) {}

func (proxy *Proxy) initDNSCryptClientKey() error { return nil }

func (proxy *Proxy) rotateDNSCryptClientKey() error { return nil }

func (proxy *Proxy) Encrypt(*ServerInfo, []byte, string) (*[32]byte, []byte, []byte, uint64, error) {
	return nil, nil, nil, 0, errNoDNSCrypt
}

func (proxy *Proxy) Decrypt(*ServerInfo, *[32]byte, []byte, []byte, uint64) ([]byte, error) {
	return nil, errNoDNSCrypt
}
