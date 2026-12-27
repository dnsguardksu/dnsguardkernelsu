package guard

import (
	"context"
	"io"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// IPv6 DNS yakalayıcı: TPROXY ile gelen sorguları yerel proxy'ye iletir ve yanıtı, uygulamanın
// sorduğu DNS sunucusunun adresinden geliyormuş gibi geri gönderir.

func transparent(extra ...int) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		e := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
			if err == nil {
				err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			}
			for _, o := range extra {
				if err == nil {
					err = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, o, 1)
				}
			}
		})
		if e != nil {
			return e
		}
		return err
	}
}

func serveTProxy6(ctx context.Context) error {
	lc := net.ListenConfig{Control: transparent(unix.IPV6_RECVORIGDSTADDR)}
	addr := net.JoinHostPort("::1", itoa(tproxyPort))
	pc, err := lc.ListenPacket(ctx, "udp6", addr)
	if err != nil {
		return err
	}
	lct := net.ListenConfig{Control: transparent()}
	ln, err := lct.Listen(ctx, "tcp6", addr)
	if err != nil {
		pc.Close()
		return err
	}
	go func() { <-ctx.Done(); pc.Close(); ln.Close() }()
	slots := make(chan struct{}, 256)
	go func() {
		uc := pc.(*net.UDPConn)
		oob := make([]byte, 256)
		for {
			buf := make([]byte, 4096)
			n, on, _, client, err := uc.ReadMsgUDP(buf, oob)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			orig := origDst(oob[:on])
			if orig == nil {
				continue
			}
			select {
			case slots <- struct{}{}:
				go func() { defer func() { <-slots }(); relayUDP(buf[:n], client, orig) }()
			default: // aşırı yük: istemci yeniden dener
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go relayTCP(c)
		}
	}()
	return nil
}

func origDst(oob []byte) *net.UDPAddr {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for i := range msgs {
		if sa, err := unix.ParseOrigDstAddr(&msgs[i]); err == nil {
			if a, ok := sa.(*unix.SockaddrInet6); ok {
				return &net.UDPAddr{IP: append(net.IP(nil), a.Addr[:]...), Port: a.Port}
			}
		}
	}
	return nil
}

func relayUDP(q []byte, client, orig *net.UDPAddr) {
	up, err := net.Dial("udp4", proxyListen)
	if err != nil {
		return
	}
	defer up.Close()
	up.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := up.Write(q); err != nil {
		return
	}
	buf := make([]byte, 65535)
	n, err := up.Read(buf)
	if err != nil {
		return
	}
	lc := net.ListenConfig{Control: transparent()}
	out, err := lc.ListenPacket(context.Background(), "udp6", orig.String())
	if err != nil {
		return
	}
	defer out.Close()
	out.WriteTo(buf[:n], client)
}

func relayTCP(c net.Conn) {
	defer c.Close()
	up, err := net.Dial("tcp4", proxyListen)
	if err != nil {
		return
	}
	defer up.Close()
	dl := time.Now().Add(30 * time.Second)
	c.SetDeadline(dl)
	up.SetDeadline(dl)
	go func() { io.Copy(up, c); up.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, up)
}
