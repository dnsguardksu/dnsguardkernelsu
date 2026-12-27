package main

// Stand-in: see crypto.go.

import "crypto/ed25519"

type CertInfo struct {
	ServerPk           [32]byte
	SharedKey          [32]byte
	MagicQuery         [ClientMagicLen]byte
	CryptoConstruction CryptoConstruction
	ForwardSecurity    bool
	PqPublicKey        []byte
	PqCertContext      []byte
}

func FetchCurrentDNSCryptCert(
	*Proxy, *string, string, ed25519.PublicKey, string, string, bool, *DNSCryptRelay, ServerBugs,
) (CertInfo, int, bool, error) {
	return CertInfo{}, 0, false, errNoDNSCrypt
}
