package main

// Stand-in: the local DoH server is left out. DNSGuard only answers plain DNS on the loopback interface.

import (
	"net"

	"github.com/jedisct1/dlog"
)

func (proxy *Proxy) localDoHListener(acceptPc *net.TCPListener) {
	acceptPc.Close()
	dlog.Fatal("The local DoH server is not included in this build")
}
