package wsconn

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const DefaultPingInterval = 25 * time.Second

// Wrap converts a *websocket.Conn into a binary-mode net.Conn and starts a
// background Ping keepalive loop to prevent idle timeouts on office proxies/NATs.
// Call the returned CancelFunc when the connection is finished.
func Wrap(parent context.Context, c *websocket.Conn, pingInterval time.Duration) (net.Conn, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	nc := websocket.NetConn(ctx, c, websocket.MessageBinary)

	if pingInterval > 0 {
		go func() {
			ticker := time.NewTicker(pingInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					pingCtx, pingCancel := context.WithTimeout(ctx, 10*time.Second)
					err := c.Ping(pingCtx)
					pingCancel()
					if err != nil {
						_ = nc.Close()
						cancel()
						return
					}
				}
			}
		}()
	}

	return nc, cancel
}

type closeWriter interface {
	CloseWrite() error
}

// Relay copies bytes bidirectionally between a and b until one direction fails
// or both hit EOF, returning the first non-EOF error encountered.
func Relay(ctx context.Context, a, b io.ReadWriteCloser) error {
	var (
		wg      sync.WaitGroup
		errOnce sync.Once
		first   error
	)
	setErr := func(err error) {
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return
		}
		errOnce.Do(func() { first = err })
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()

	copyDir := func(dst, src io.ReadWriteCloser, closeDstOnEOF bool) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		setErr(err)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else if closeDstOnEOF {
			_ = dst.Close()
		}
	}

	wg.Add(2)
	go copyDir(b, a, true)
	go copyDir(a, b, false)
	wg.Wait()

	close(done)
	_ = a.Close()
	_ = b.Close()
	return first
}
