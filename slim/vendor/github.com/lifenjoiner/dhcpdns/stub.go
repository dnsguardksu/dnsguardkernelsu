// Package dhcpdns is a stand-in: DNSGuard never forwards queries to DHCP-provided DNS servers.
package dhcpdns

import (
	"errors"
	"net"
)

type Detector struct{ RemoteIPPort string }

var errNotIncluded = errors.New("DHCP detection is not included in this build")

func (*Detector) Serve(int, int) error { return errNotIncluded }

func (*Detector) Status() (int, string, []net.IP, error) { return 0, "", nil, errNotIncluded }
