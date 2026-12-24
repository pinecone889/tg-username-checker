package fragment

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	socks4Version = 0x04
	socks4Connect = 0x01
	socks4Granted = 0x5A
)

// socks4Dialer implements a minimal SOCKS4/SOCKS4a TCP dialer with context
// cancellation support, kill-switch target validation, and optional userid
// (never echoed in errors).
type socks4Dialer struct {
	address string
	userID  string
	forward *killSwitchDialer
}

func newSOCKS4Dialer(address, userID string, forward *killSwitchDialer, timeout time.Duration) *socks4Dialer {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if forward == nil {
		forward = newKillSwitchDialer(address, timeout)
	}
	return &socks4Dialer{
		address: address,
		userID:  userID,
		forward: forward,
	}
}

func (d *socks4Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks4: unsupported network %q", network)
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks4: invalid target address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks4: invalid target port %q", portStr)
	}
	if strings.IndexByte(d.userID, 0) >= 0 {
		return nil, errors.New("socks4: invalid proxy userid")
	}
	if strings.IndexByte(host, 0) >= 0 {
		return nil, errors.New("socks4: invalid target host")
	}

	conn, err := d.forward.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, fmt.Errorf("socks4: proxy dial failed: %w", err)
	}

	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = conn.Close()
		}
	}()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else if d.forward.dialer.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(d.forward.dialer.Timeout))
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	req, err := buildSOCKS4Request(host, uint16(port), d.userID)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("socks4: handshake write failed: %w", err)
	}

	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("socks4: handshake read failed: %w", err)
	}

	if resp[0] != 0x00 || resp[1] != socks4Granted {
		return nil, fmt.Errorf("socks4: request rejected (code 0x%02x)", resp[1])
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// Clear handshake deadline so the caller's HTTP transport governs I/O.
	_ = conn.SetDeadline(time.Time{})
	closeOnErr = false
	return conn, nil
}

func buildSOCKS4Request(host string, port uint16, userID string) ([]byte, error) {
	ip := net.ParseIP(host)
	var ip4 net.IP
	if ip != nil {
		ip4 = ip.To4()
		if ip4 == nil {
			return nil, errors.New("socks4: literal IPv6 target addresses are not supported")
		}
	}

	var buf []byte
	if ip4 != nil {
		buf = make([]byte, 0, 8+len(userID)+1)
		buf = append(buf, socks4Version, socks4Connect)
		buf = binary.BigEndian.AppendUint16(buf, port)
		buf = append(buf, ip4[0], ip4[1], ip4[2], ip4[3])
		buf = append(buf, userID...)
		buf = append(buf, 0x00)
	} else {
		// SOCKS4a: magic IP 0.0.0.1 signals a trailing null-terminated domain name.
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("socks4a: invalid domain length")
		}
		buf = make([]byte, 0, 8+len(userID)+1+len(host)+1)
		buf = append(buf, socks4Version, socks4Connect)
		buf = binary.BigEndian.AppendUint16(buf, port)
		buf = append(buf, 0x00, 0x00, 0x00, 0x01)
		buf = append(buf, userID...)
		buf = append(buf, 0x00)
		buf = append(buf, host...)
		buf = append(buf, 0x00)
	}
	return buf, nil
}
