package androiddns

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func AutoReplace() error {
	if runtime.GOOS == "android" && !CGO_ENABLED {
		if err := ReplaceDNSResolver(false); err != nil {
			return err
		}
	}

	return nil
}

func MustAutoReplace() {
	err := AutoReplace()
	if err != nil {
		panic(err)
	}
}

const ANDROID_DNS_PROXY_SOCKET = "/dev/socket/dnsproxyd"

const (
	ANDROID_DNS_COMMAND_LIMIT = 512
	ANDROID_DNS_ANSWER_LIMIT  = 64 << 10
	ANDROID_DNS_PACKET_LIMIT  = 1<<16 - 1
)

type ResolverOption struct {
	SocketPath  string
	ConnTimeout time.Duration
}

func ReplaceDNSResolver(force bool, opt ...*ResolverOption) error {
	if CGO_ENABLED && !force {
		return errors.New("replace android DNS resolver but CGO_ENABLED, which means default DNS resolver is OK")
	}

	var option *ResolverOption
	if len(opt) > 0 {
		option = opt[0]
	} else {
		option = &ResolverOption{
			SocketPath:  ANDROID_DNS_PROXY_SOCKET,
			ConnTimeout: time.Second,
		}
	}

	conn, err := net.DialTimeout("unix", option.SocketPath, option.ConnTimeout)
	if err != nil {
		return err
	}
	_ = conn.Close()

	*net.DefaultResolver = *NewAndroidDNSResolver(option.SocketPath, option.ConnTimeout)
	return nil
}

func NewAndroidDNSResolver(socketPath string, timeout time.Duration) *net.Resolver {
	return NewAndroidDNSResolverWithDialer(func(ctx context.Context) (net.Conn, error) {
		if conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socketPath); err != nil {
			return nil, err
		} else {
			if deadline, ok := ctx.Deadline(); ok {
				conn.SetDeadline(deadline)
			} else {
				conn.SetDeadline(time.Now().Add(timeout))
			}
			return conn, nil
		}
	})
}

func NewAndroidDNSResolverWithDialer(dialUpstream func(context.Context) (net.Conn, error)) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			transport, err := parseDNSTransport(network)
			if err != nil {
				return nil, err
			}

			upstream, err := dialUpstream(ctx)
			if err != nil {
				return nil, fmt.Errorf("connect to Android DNS proxy: %w", err)
			}

			resolverConn, proxySide := net.Pipe()
			go ServeAndroidDNSQuery(ctx, transport, proxySide, upstream)
			if transport == DNS_TRANSPORT_UDP {
				return packetConnAdapter{Conn: resolverConn}, nil
			}
			return resolverConn, nil
		},
	}
}

type dnsTransport int

const (
	DNS_TRANSPORT_UDP dnsTransport = iota
	DNS_TRANSPORT_TCP
)

func parseDNSTransport(network string) (dnsTransport, error) {
	switch {
	case strings.HasPrefix(network, "udp"):
		return DNS_TRANSPORT_UDP, nil
	case strings.HasPrefix(network, "tcp"):
		return DNS_TRANSPORT_TCP, nil
	default:
		return 0, fmt.Errorf("unsupported DNS network %q", network)
	}
}

type packetConnAdapter struct {
	net.Conn
}

func (c packetConnAdapter) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(buffer)
	return n, c.Conn.RemoteAddr(), err
}

func (c packetConnAdapter) WriteTo(buffer []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(buffer)
}

func ServeAndroidDNSQuery(ctx context.Context, transport dnsTransport, client, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancellation()

	query, err := ReadResolverDNSQuery(client, transport)
	if err != nil {
		return
	}
	answer, err := AndroidDNSExchange(ctx, upstream, query)
	if err != nil {
		return
	}
	if transport == DNS_TRANSPORT_TCP {
		if err := WriteTCPDNSMessage(client, answer); err != nil {
			return
		}
		return
	}
	_, _ = client.Write(answer)
}

func ReadResolverDNSQuery(conn net.Conn, transport dnsTransport) ([]byte, error) {
	if transport == DNS_TRANSPORT_TCP {
		return ReadTCPDNSMessage(conn)
	}

	query := make([]byte, ANDROID_DNS_PACKET_LIMIT)
	n, err := conn.Read(query)
	if err != nil {
		return nil, err
	}
	return query[:n], nil
}

func ReadTCPDNSMessage(conn net.Conn) ([]byte, error) {
	var lengthBytes [2]byte
	if _, err := io.ReadFull(conn, lengthBytes[:]); err != nil {
		return nil, err
	}

	length := int(binary.BigEndian.Uint16(lengthBytes[:]))
	if length == 0 {
		return nil, fmt.Errorf("empty DNS query")
	}

	message := make([]byte, length)
	if _, err := io.ReadFull(conn, message); err != nil {
		return nil, err
	}
	return message, nil
}

func WriteTCPDNSMessage(conn net.Conn, message []byte) error {
	if len(message) > ANDROID_DNS_PACKET_LIMIT {
		return fmt.Errorf("DNS answer exceeds TCP message limit")
	}

	framedMessage := make([]byte, 2+len(message))
	binary.BigEndian.PutUint16(framedMessage, uint16(len(message)))
	copy(framedMessage[2:], message)

	_, err := conn.Write(framedMessage)
	return err
}

func AndroidDNSExchange(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	command, err := BuildAndroidDNSCommand(query)
	if err != nil {
		return nil, err
	}

	stopCancellation := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancellation()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set Android DNS deadline: %w", err)
		}
	}

	n, err := conn.Write(command)
	if err != nil {
		return nil, fmt.Errorf("write Android DNS query: %w", err)
	}
	if n != len(command) {
		return nil, io.ErrShortWrite
	}
	if closeWriter, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := closeWriter.CloseWrite(); err != nil {
			return nil, fmt.Errorf("close Android DNS query: %w", err)
		}
	}

	return ReadAndroidDNSResponse(conn)
}

func BuildAndroidDNSCommand(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, fmt.Errorf("Android DNS query is shorter than a DNS header")
	}
	command := "resnsend 0 0 " + base64.StdEncoding.EncodeToString(query) + "\x00"
	if len(command) > ANDROID_DNS_COMMAND_LIMIT {
		return nil, fmt.Errorf("Android DNS query exceeds the dnsproxyd command limit")
	}
	return []byte(command), nil
}

func ReadAndroidDNSResponse(conn io.Reader) ([]byte, error) {
	var responseCode [4]byte
	if _, err := io.ReadFull(conn, responseCode[:]); err != nil {
		return nil, fmt.Errorf("read Android DNS result: %w", err)
	}
	rcode := int32(binary.BigEndian.Uint32(responseCode[:]))
	if rcode < 0 {
		return nil, fmt.Errorf("Android DNS proxy: %w", syscall.Errno(-rcode))
	}
	if rcode > 15 {
		return nil, fmt.Errorf("Android DNS proxy returned invalid response code %d", rcode)
	}

	if _, err := io.ReadFull(conn, responseCode[:]); err != nil {
		return nil, fmt.Errorf("read Android DNS answer length: %w", err)
	}
	answerLength := int32(binary.BigEndian.Uint32(responseCode[:]))
	if answerLength < 12 || answerLength > ANDROID_DNS_ANSWER_LIMIT {
		return nil, fmt.Errorf("Android DNS proxy returned invalid answer length %d", answerLength)
	}
	answer := make([]byte, int(answerLength))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return nil, fmt.Errorf("read Android DNS answer: %w", err)
	}
	answer[2] |= 0x80
	answer[3] = answer[3]&0xf0 | byte(rcode)
	return answer, nil
}
