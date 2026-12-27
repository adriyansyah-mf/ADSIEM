//go:build windows

package amsi

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// pipeSDDL: SYSTEM, Administrators and the creator (OW: it creates the
// further instances) own the pipe; everyone, app
// containers included, may read and write a message but never create an
// instance (no FILE_APPEND_DATA, which on a pipe is FILE_CREATE_PIPE_INSTANCE);
// low-integrity processes may write too (a sandboxed browser's scripts).
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12018b;;;WD)(A;;0x12018b;;;AC)S:(ML;;NW;;;LW)"

const (
	ioTimeout   = 5 * time.Second
	defaultPool = 8
)

// Server answers the DLL.
type Server struct {
	// Judge returns true when the content must not run; pid is the client
	// process as the kernel reports it.
	Judge     func(ctx context.Context, pid uint32, r Request) bool
	Instances int // concurrent connections (default 8)
}

// Serve listens until ctx ends. It fails at once with ErrSquatted when the
// name is taken.
func (s *Server) Serve(ctx context.Context) error {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return fmt.Errorf("amsi: pipe security: %w", err)
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	first, err := create(sa, true)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return ErrSquatted
		}
		return err
	}
	n := s.Instances
	if n <= 0 {
		n = defaultPool
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(h windows.Handle) {
			defer wg.Done()
			s.loop(ctx, sa, h)
		}(func() windows.Handle {
			if i == 0 {
				return first
			}
			return 0
		}())
	}
	wg.Wait()
	return ctx.Err()
}

func create(sa *windows.SecurityAttributes, first bool) (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString(PipeName)
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(name, flags,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 4096, 1<<20, 0, sa)
}

// loop serves one instance after another; h is a ready instance or 0.
func (s *Server) loop(ctx context.Context, sa *windows.SecurityAttributes, h windows.Handle) {
	for ctx.Err() == nil {
		if h == 0 {
			var err error
			if h, err = create(sa, false); err != nil {
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
				}
				continue
			}
		}
		s.serveOne(ctx, h)
		windows.DisconnectNamedPipe(h)
		windows.CloseHandle(h)
		h = 0
	}
	if h != 0 {
		windows.CloseHandle(h)
	}
}

// overlapped runs one I/O and waits for it, until timeout (0: until ctx
// ends); it cancels the I/O when it gives up.
func overlapped(ctx context.Context, h windows.Handle, timeout time.Duration, start func(*windows.Overlapped) error) (uint32, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	err = start(ov)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) && !errors.Is(err, windows.ERROR_MORE_DATA) &&
		!errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return 0, err
	}
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return 0, nil
	}
	deadline := time.Now().Add(timeout)
	for {
		ms := uint32(200)
		r, _ := windows.WaitForSingleObject(ev, ms)
		if r == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil || (timeout > 0 && time.Now().After(deadline)) {
			windows.CancelIoEx(h, ov)
			var n uint32
			windows.GetOverlappedResult(h, ov, &n, true)
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, windows.ERROR_TIMEOUT
		}
	}
	var n uint32
	err = windows.GetOverlappedResult(h, ov, &n, false)
	return n, err
}

func (s *Server) serveOne(ctx context.Context, h windows.Handle) {
	if _, err := overlapped(ctx, h, 0, func(ov *windows.Overlapped) error { return windows.ConnectNamedPipe(h, ov) }); err != nil {
		return
	}
	var pid uint32
	windows.GetNamedPipeClientProcessId(h, &pid)
	msg := make([]byte, 0, 64<<10)
	buf := make([]byte, 64<<10)
	for {
		n, err := overlapped(ctx, h, ioTimeout, func(ov *windows.Overlapped) error {
			return windows.ReadFile(h, buf, nil, ov)
		})
		msg = append(msg, buf[:n]...)
		if len(msg) > MaxRequest {
			return
		}
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			return
		}
	}
	req, err := ParseRequest(msg)
	detected := false
	if err == nil && s.Judge != nil {
		detected = s.Judge(ctx, pid, req)
	}
	reply := Reply(detected)
	if _, err := overlapped(ctx, h, ioTimeout, func(ov *windows.Overlapped) error {
		return windows.WriteFile(h, reply, nil, ov)
	}); err != nil {
		return
	}
	// the client closes once it has read the reply; disconnecting before
	// would throw the reply away
	overlapped(ctx, h, ioTimeout, func(ov *windows.Overlapped) error {
		return windows.ReadFile(h, buf[:1], nil, ov)
	})
}
