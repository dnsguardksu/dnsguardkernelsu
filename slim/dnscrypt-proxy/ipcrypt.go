package main

// Stand-in: encryption of client addresses in logs is left out. The only client is the phone itself.

import "errors"

type IPCryptConfig struct{}

func NewIPCryptConfig(keyHex string, algorithm string) (*IPCryptConfig, error) {
	if algorithm != "" && algorithm != "none" {
		return nil, errors.New("IP encryption is not included in this build")
	}
	return nil, nil
}

func (*IPCryptConfig) EncryptIPString(ip string) string { return ip }
