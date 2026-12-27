//go:build windows

package amsi

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The real DLL, loaded into the test process the way amsi.dll loads it
// (DllGetClassObject, IClassFactory, IAntimalwareProvider), scanning through
// a fake IAmsiStream against the agent's pipe server. Needs the built DLL
// (provider/build.sh or build.bat); skipped without it.

var (
	clsidProvider = windows.GUID{Data1: 0x7d3a5e2c, Data2: 0x4b19, Data3: 0x4c8e, Data4: [8]byte{0x9f, 0x6a, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69}}
	iidFactory    = windows.GUID{Data1: 1, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidProvider   = windows.GUID{Data1: 0xb2cabfe3, Data2: 0xfe04, Data3: 0x42b1, Data4: [8]byte{0xa5, 0xdf, 0x08, 0xd4, 0x83, 0xd4, 0xd1, 0x25}}
)

const (
	eNotImpl = 0x80004001
	eFail    = 0x80004005
)

// fakeStream is an IAmsiStream: the vtable pointer first.
type fakeStream struct {
	vtbl    *[5]uintptr
	app     []byte // UTF-16 with NUL
	name    []byte
	content []byte
	noAddr  bool // Read instead of CONTENT_ADDRESS
}

var (
	streams   sync.Map // *fakeStream address -> *fakeStream
	streamVt  [5]uintptr
	streamVtO sync.Once
)

func streamOf(this unsafe.Pointer) *fakeStream {
	v, _ := streams.Load(this)
	return v.(*fakeStream)
}

func put(data unsafe.Pointer, size uintptr, ret unsafe.Pointer, b []byte) uintptr {
	*(*uint32)(ret) = uint32(len(b))
	if uintptr(len(b)) > size {
		return 0x8007007A // E_NOT_SUFFICIENT_BUFFER
	}
	copy(unsafe.Slice((*byte)(data), len(b)), b)
	return 0
}

func vtable() *[5]uintptr {
	streamVtO.Do(func() {
		streamVt[0] = windows.NewCallback(func(this, riid, ppv unsafe.Pointer) uintptr { return eNotImpl })
		streamVt[1] = windows.NewCallback(func(this unsafe.Pointer) uintptr { return 1 })
		streamVt[2] = windows.NewCallback(func(this unsafe.Pointer) uintptr { return 1 })
		streamVt[3] = windows.NewCallback(func(this unsafe.Pointer, attr, size uintptr, data, ret unsafe.Pointer) uintptr {
			attr, size = uintptr(uint32(attr)), uintptr(uint32(size))
			s := streamOf(this)
			var tmp [8]byte
			switch attr {
			case 0:
				return put(data, size, ret, s.app)
			case 1:
				return put(data, size, ret, s.name)
			case 2:
				*(*uint64)(unsafe.Pointer(&tmp[0])) = uint64(len(s.content))
				return put(data, size, ret, tmp[:])
			case 3:
				if s.noAddr || len(s.content) == 0 {
					return eNotImpl
				}
				*(*unsafe.Pointer)(unsafe.Pointer(&tmp[0])) = unsafe.Pointer(&s.content[0])
				return put(data, size, ret, tmp[:])
			case 4:
				*(*uint64)(unsafe.Pointer(&tmp[0])) = 9
				return put(data, size, ret, tmp[:])
			}
			return eNotImpl
		})
		streamVt[4] = windows.NewCallback(func(this unsafe.Pointer, pos, size uintptr, buf, read unsafe.Pointer) uintptr {
			size = uintptr(uint32(size)) // ULONG: the upper half of the register is not ours
			s := streamOf(this)
			if pos > uintptr(len(s.content)) {
				return eFail
			}
			n := copy(unsafe.Slice((*byte)(buf), size), s.content[pos:])
			*(*uint32)(read) = uint32(n)
			return 0
		})
	})
	return &streamVt
}

// call: callers pass &x converted to uintptr in the argument list; the
// directive moves those variables to the heap for the call's duration.
//
//go:uintptrescapes
func call(fn uintptr, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(fn, args...)
	return r
}

func method(obj unsafe.Pointer, i int) uintptr {
	vt := *(*unsafe.Pointer)(obj)
	return *(*uintptr)(unsafe.Add(vt, uintptr(i)*unsafe.Sizeof(uintptr(0))))
}

func loadProvider(t *testing.T) unsafe.Pointer {
	p, _ := filepath.Abs(filepath.Join("provider", "siem_amsi.dll"))
	if _, err := os.Stat(p); err != nil {
		t.Skip("provider/siem_amsi.dll not built (provider/build.sh or build.bat)")
	}
	dll, err := windows.LoadDLL(p)
	if err != nil {
		t.Fatal(err)
	}
	get, err := dll.FindProc("DllGetClassObject")
	if err != nil {
		t.Fatal(err)
	}
	var factory unsafe.Pointer
	if hr, _, _ := get.Call(uintptr(unsafe.Pointer(&clsidProvider)), uintptr(unsafe.Pointer(&iidFactory)),
		uintptr(unsafe.Pointer(&factory))); hr != 0 {
		t.Fatalf("DllGetClassObject: %#x", hr)
	}
	var prov unsafe.Pointer
	if hr := call(method(factory, 3), uintptr(factory), 0, uintptr(unsafe.Pointer(&iidProvider)), uintptr(unsafe.Pointer(&prov))); hr != 0 {
		t.Fatalf("CreateInstance: %#x", hr)
	}
	return prov
}

func scan(prov unsafe.Pointer, s *fakeStream) uint32 {
	s.vtbl = vtable()
	key := unsafe.Pointer(s)
	streams.Store(key, s)
	defer streams.Delete(key)
	var result uint32 = 0xdead
	call(method(prov, 3), uintptr(prov), uintptr(key), uintptr(unsafe.Pointer(&result)))
	return result
}

func z16(s string) []byte { return append(enc16(s), 0, 0) }

// startServer runs srv on the agent's pipe name until the returned stop (or
// the test's cleanup), and stop returns only once Serve has closed every
// instance. A server a test leaves running holds the name for about 100 ms
// after its context ends, so the next test's server would be squatted and
// its scans would fail open: wait for it instead.
func startServer(t *testing.T, srv *Server) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	select {
	case err := <-done:
		cancel()
		t.Fatalf("agent pipe did not start: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	return stop
}

func TestProviderDLLAsksTheAgent(t *testing.T) {
	prov := loadProvider(t)
	type seen struct {
		pid uint32
		r   Request
	}
	got := make(chan seen, 4)
	srv := &Server{Judge: func(_ context.Context, pid uint32, r Request) bool {
		got <- seen{pid, r}
		return bytes.Contains(Text(r.Content), []byte("Invoke-Mimikatz"))
	}}
	stop := startServer(t, srv)

	evil := &fakeStream{app: z16("PowerShell_C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0"),
		name: z16(`C:\Users\a\run.ps1`), content: enc16("Invoke-Mimikatz -DumpCreds")}
	if r := scan(prov, evil); r != 32768 {
		t.Fatalf("result = %d, want AMSI_RESULT_DETECTED", r)
	}
	s := <-got
	if s.pid != uint32(os.Getpid()) || s.r.Name != `C:\Users\a\run.ps1` || s.r.Session != 9 ||
		string(Text(s.r.Content)) != "Invoke-Mimikatz -DumpCreds" || s.r.App == "" {
		t.Fatalf("request = %+v (pid %d)", s.r, s.pid)
	}
	// content read through IAmsiStream::Read when there is no address
	clean := &fakeStream{app: z16("OFFICE_VBA"), content: []byte("Sub AutoOpen()\r\nMsgBox 1\r\nEnd Sub"), noAddr: true}
	if r := scan(prov, clean); r != 1 {
		t.Fatalf("result = %d, want AMSI_RESULT_NOT_DETECTED", r)
	}
	if s := <-got; string(s.r.Content) != "Sub AutoOpen()\r\nMsgBox 1\r\nEnd Sub" || s.r.App != "OFFICE_VBA" {
		t.Fatalf("request = %+v", s.r)
	}

	// DisplayName
	var name *uint16
	if hr := call(method(prov, 5), uintptr(prov), uintptr(unsafe.Pointer(&name))); hr != 0 || windows.UTF16PtrToString(name) != "SIEM Agent" {
		t.Fatalf("DisplayName: %#x", hr)
	}
	windows.CoTaskMemFree(unsafe.Pointer(name))

	// a second server on the same name is refused: nobody can take it over
	if err := (&Server{}).Serve(context.Background()); err != ErrSquatted {
		t.Fatalf("second server: %v", err)
	}

	// the agent gone: fails open, quickly
	stop()
	start := time.Now()
	if r := scan(prov, evil); r != 1 {
		t.Fatalf("without the agent: %d", r)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("without the agent the scan took %v", d)
	}
}

func TestProviderDLLFailsOpenOnASlowAgent(t *testing.T) {
	prov := loadProvider(t)
	srv := &Server{Instances: 1, Judge: func(ctx context.Context, _ uint32, _ Request) bool {
		select {
		case <-ctx.Done():
		case <-time.After(4 * time.Second):
		}
		return true
	}}
	startServer(t, srv)
	start := time.Now()
	if r := scan(prov, &fakeStream{app: z16("x"), content: []byte("anything")}); r != 1 {
		t.Fatalf("result = %d", r)
	}
	if d := time.Since(start); d < 1500*time.Millisecond || d > 3500*time.Millisecond {
		t.Fatalf("timed out after %v, want about 2 s", d)
	}
}

// A pipe on the agent's name owned by someone else (here LocalService, set
// with SeRestorePrivilege, so the test needs elevation) gets no script: the
// DLL hangs up before writing and fails open.
func TestProviderDLLIgnoresAForeignPipeOwner(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs elevation (SeRestorePrivilege sets a foreign owner)")
	}
	prov := loadProvider(t)
	if err := enablePrivilege("SeRestorePrivilege"); err != nil {
		t.Skip(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:LSD:(A;;GA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(PipeName)
	h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT, 1, 4096, 4096, 0, sa)
	if err != nil {
		t.Skipf("pipe with a foreign owner: %v (the agent's pipe may be running)", err)
	}
	defer windows.CloseHandle(h)
	connected := make(chan []byte, 1)
	go func() {
		windows.ConnectNamedPipe(h, nil)
		buf := make([]byte, 64)
		var n uint32
		windows.ReadFile(h, buf, &n, nil)
		connected <- buf[:n]
	}()
	if r := scan(prov, &fakeStream{app: z16("PowerShell"), content: enc16("Invoke-Mimikatz")}); r != 1 {
		t.Fatalf("result = %d, want not detected (fail open)", r)
	}
	select {
	case b := <-connected:
		if len(b) != 0 {
			t.Fatalf("the foreign server received %d bytes", len(b))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the DLL never connected")
	}
}

func enablePrivilege(name string) error {
	var luid windows.LUID
	n, _ := windows.UTF16PtrFromString(name)
	if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
		return err
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	if windows.GetLastError() == windows.ERROR_NOT_ALL_ASSIGNED {
		return windows.ERROR_NOT_ALL_ASSIGNED
	}
	return nil
}
