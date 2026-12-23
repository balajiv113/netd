//go:build unix

package netd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// lastMessage is netd's last line that is not a part of its help.
func lastMessage(b []byte) (last string) {
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "netd: ") {
			last = l
		}
	}
	return last
}

func socketPair(kind int) (ours, theirs *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, kind, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, os.NewSyscallError("socketpair", err)
	}
	return os.NewFile(uintptr(fds[0]), "netd"), os.NewFile(uintptr(fds[1]), "netd"), nil
}

// unixConn takes over f.
func unixConn(f *os.File) (*net.UnixConn, error) {
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, errors.New("netd: not a Unix socket")
	}
	return u, nil
}

// pool has connections to netd. Each takes one request at a time.
type pool struct {
	dial   func(context.Context) (*net.UnixConn, error)
	mu     sync.Mutex
	idle   []*net.UnixConn
	busy   map[*net.UnixConn]struct{}
	closed bool
}

const maxIdle = 4

func (p *pool) call(ctx context.Context, request []byte, file *os.File) ([]byte, *os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, ErrClosed
	}
	var c *net.UnixConn
	if k := len(p.idle); k > 0 {
		c, p.idle = p.idle[k-1], p.idle[:k-1]
	}
	p.mu.Unlock()
	if c == nil {
		var err error
		if c, err = p.dial(ctx); err != nil {
			return nil, nil, err
		}
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		c.Close()
		return nil, nil, ErrClosed
	}
	if p.busy == nil {
		p.busy = map[*net.UnixConn]struct{}{}
	}
	p.busy[c] = struct{}{}
	p.mu.Unlock()

	answer, f, err := exchange(ctx, c, request, file)

	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.busy, c)
	if err != nil || p.closed || len(p.idle) >= maxIdle {
		c.Close() // an answer may still come
	} else {
		p.idle = append(p.idle, c)
	}
	if err != nil && p.closed {
		err = ErrClosed
	}
	return answer, f, err
}

func (p *pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, c := range p.idle {
		c.Close()
	}
	for c := range p.busy {
		c.Close()
	}
	p.idle = nil
}

// exchange sends a line and reads one.
func exchange(ctx context.Context, c *net.UnixConn, request []byte, file *os.File) (answer []byte, got *os.File, err error) {
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() && err == nil {
			// It came in time after all, but the connection is of no more use.
			_ = c.SetDeadline(time.Time{})
			err = ctx.Err()
		}
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			if got != nil {
				got.Close()
				got = nil
			}
		}
	}()
	if file != nil {
		// Not Fd, which would make the file blocking.
		raw, err := file.SyscallConn()
		if err != nil {
			return nil, nil, err
		}
		var sent error
		if err := raw.Control(func(fd uintptr) {
			_, _, sent = c.WriteMsgUnix(append(request, '\n'), syscall.UnixRights(int(fd)), nil)
		}); err != nil {
			return nil, nil, err
		}
		if sent != nil {
			return nil, nil, broken(sent)
		}
	} else if _, err := c.Write(append(request, '\n')); err != nil {
		return nil, nil, broken(err)
	}
	b, oob := make([]byte, 16<<10), make([]byte, syscall.CmsgSpace(4*8))
	for {
		n, k, _, _, err := c.ReadMsgUnix(b, oob)
		if k > 0 {
			for _, f := range files(oob[:k]) {
				if got != nil {
					got.Close()
				}
				got = f
			}
		}
		if err != nil {
			return nil, got, broken(err)
		}
		if n == 0 {
			return nil, got, ErrClosed
		}
		answer = append(answer, b[:n]...)
		if line, _, ok := bytes.Cut(answer, []byte("\n")); ok {
			if got != nil {
				_, _ = c.Write([]byte("\n")) // it is here
			}
			return line, got, nil
		}
	}
}

// broken is ErrClosed if the reason is that netd has left.
func broken(err error) error {
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed) {
		return ErrClosed
	}
	return err
}

func files(oob []byte) (list []*os.File) {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	for _, m := range messages {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			list = append(list, os.NewFile(uintptr(fd), "netd"))
		}
	}
	return list
}
