/*
 * siem_amsi.dll: the SIEM agent's AMSI provider.
 *
 * Windows loads it into every process that uses AMSI (PowerShell, the
 * Windows Script Host, Office VBA, .NET Assembly.Load, ...) and calls Scan
 * with the content about to run, already deobfuscated. The DLL judges
 * nothing itself: it hands the content to the agent over the named pipe
 * \\.\pipe\siem-agent-amsi and returns what the agent answers.
 *
 * Everything fails open: no agent, a busy or slow agent (more than
 * SIEM_TIMEOUT_MS), an error of any kind is "not detected". The DLL must
 * never break the process it is loaded into.
 *
 * Wire format (little endian), one request and one reply per connection:
 *   request: "SAMI" u32 version=1, u32 pid, u32 app_bytes, u32 name_bytes,
 *            u32 content_bytes, u32 flags (1: truncated), u32 reserved,
 *            u64 session, then app name and content name (UTF-16LE) and
 *            the content (as AMSI gave it)
 *   reply:   "SAMR" u32 verdict (0 clean, 1 detected)
 *
 * Built with MinGW-w64 or MSVC: no CRT calls beyond the compiler's own.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>

#define SIEM_PIPE L"\\\\.\\pipe\\siem-agent-amsi"
#define SIEM_TIMEOUT_MS 2000
#define SIEM_MAX_CONTENT (4u * 1024u * 1024u)
#define SIEM_MAX_NAME 1024 /* bytes of each UTF-16 name */
#define SIEM_HEADER 40
/* no FILE_APPEND_DATA: on a pipe that is the right to create instances, which
 * the agent grants nobody (GENERIC_WRITE would be refused) */
#define SIEM_ACCESS (GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES)

#define AMSI_ATTR_APP_NAME 0
#define AMSI_ATTR_CONTENT_NAME 1
#define AMSI_ATTR_CONTENT_SIZE 2
#define AMSI_ATTR_CONTENT_ADDRESS 3
#define AMSI_ATTR_SESSION 4
#define AMSI_RES_NOT_DETECTED 1
#define AMSI_RES_DETECTED 32768

/* {7D3A5E2C-4B19-4C8E-9F6A-1E2D3C4B5A69}: the agent registers this CLSID */
static const GUID CLSID_SiemAmsi = {0x7d3a5e2c, 0x4b19, 0x4c8e, {0x9f, 0x6a, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69}};
/* amsi.h */
static const GUID IID_SiemAntimalwareProvider = {0xb2cabfe3, 0xfe04, 0x42b1, {0xa5, 0xdf, 0x08, 0xd4, 0x83, 0xd4, 0xd1, 0x25}};
static const GUID IID_SiemUnknown = {0x00000000, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID IID_SiemClassFactory = {0x00000001, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

static volatile LONG g_objects = 0; /* live providers + server locks */

/* ---- IAmsiStream (only what is called) ---- */
typedef struct SiemAmsiStream SiemAmsiStream;
typedef struct {
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(SiemAmsiStream *, REFIID, void **);
    ULONG(STDMETHODCALLTYPE *AddRef)(SiemAmsiStream *);
    ULONG(STDMETHODCALLTYPE *Release)(SiemAmsiStream *);
    HRESULT(STDMETHODCALLTYPE *GetAttribute)(SiemAmsiStream *, int attribute, ULONG dataSize, unsigned char *data, ULONG *retData);
    HRESULT(STDMETHODCALLTYPE *Read)(SiemAmsiStream *, ULONGLONG position, ULONG size, unsigned char *buffer, ULONG *readSize);
} SiemAmsiStreamVtbl;
struct SiemAmsiStream {
    const SiemAmsiStreamVtbl *lpVtbl;
};

static int same_guid(const GUID *a, const GUID *b) {
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    int i;
    for (i = 0; i < (int)sizeof(GUID); i++)
        if (x[i] != y[i]) return 0;
    return 1;
}

static void put32(unsigned char *p, DWORD v) {
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

static void put64(unsigned char *p, ULONGLONG v) {
    put32(p, (DWORD)v);
    put32(p + 4, (DWORD)(v >> 32));
}

static void copy_bytes(unsigned char *dst, const unsigned char *src, SIZE_T n) {
    while (n--) *dst++ = *src++;
}

/* wait for an overlapped operation; cancels it on timeout */
static BOOL finish(HANDLE h, OVERLAPPED *ov, BOOL started, DWORD *done, DWORD deadline) {
    DWORD now, left;
    if (started) return GetOverlappedResult(h, ov, done, FALSE);
    if (GetLastError() != ERROR_IO_PENDING && GetLastError() != ERROR_MORE_DATA) return FALSE;
    now = GetTickCount();
    left = (int)(deadline - now) > 0 ? deadline - now : 0;
    if (WaitForSingleObject(ov->hEvent, left) != WAIT_OBJECT_0) {
        CancelIoEx(h, ov);
        GetOverlappedResult(h, ov, done, TRUE);
        return FALSE;
    }
    return GetOverlappedResult(h, ov, done, FALSE);
}

/* trusted_server: the pipe belongs to SYSTEM or Administrators (the agent
 * service), or to this process's own user. Anyone else who took the name
 * while the agent was down would receive every script of this process and
 * decide what may run; a process's own user can already patch its AMSI. The
 * agent's DACL grants clients READ_CONTROL, so the owner can be read. */
static int trusted_server(HANDLE pipe) {
    unsigned char sdbuf[512], tokbuf[256];
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)sdbuf;
    PSID owner = NULL;
    BOOL defaulted = FALSE;
    DWORD need = 0;
    HANDLE tok;
    int ok = 0;

    if (!GetKernelObjectSecurity(pipe, OWNER_SECURITY_INFORMATION, sd, sizeof(sdbuf), &need)) return 0;
    if (!GetSecurityDescriptorOwner(sd, &owner, &defaulted) || !owner || !IsValidSid(owner)) return 0;
    if (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid)) return 1;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenUser, tokbuf, sizeof(tokbuf), &need))
            ok = EqualSid(owner, ((TOKEN_USER *)tokbuf)->User.Sid) != 0;
        CloseHandle(tok);
    }
    return ok;
}

/* sends the request; returns 1 when the agent answered "detected" */
static int ask_agent(const unsigned char *req, DWORD len) {
    HANDLE h, ev;
    OVERLAPPED ov;
    unsigned char reply[8];
    DWORD done = 0, mode = PIPE_READMODE_MESSAGE, deadline = GetTickCount() + SIEM_TIMEOUT_MS;
    int verdict = 0;
    BOOL ok;

    /* identification only: a server that is not the agent cannot act as us */
    h = CreateFileW(SIEM_PIPE, SIEM_ACCESS, 0, NULL, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY && WaitNamedPipeW(SIEM_PIPE, 250))
        h = CreateFileW(SIEM_PIPE, SIEM_ACCESS, 0, NULL, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!trusted_server(h)) {
        CloseHandle(h);
        return 0;
    }
    SetNamedPipeHandleState(h, &mode, NULL, NULL);
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) {
        CloseHandle(h);
        return 0;
    }
    ZeroMemory(&ov, sizeof(ov));
    ov.hEvent = ev;
    ok = WriteFile(h, req, len, NULL, &ov);
    if (finish(h, &ov, ok, &done, deadline) && done == len) {
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = ev;
        ResetEvent(ev);
        done = 0;
        ok = ReadFile(h, reply, sizeof(reply), NULL, &ov);
        if (finish(h, &ov, ok, &done, deadline) && done == sizeof(reply) &&
            reply[0] == 'S' && reply[1] == 'A' && reply[2] == 'M' && reply[3] == 'R')
            verdict = reply[4] == 1;
    }
    CloseHandle(ev);
    CloseHandle(h);
    return verdict;
}

/* ---- the provider ---- */
typedef struct SiemProvider SiemProvider;
typedef struct {
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(SiemProvider *, REFIID, void **);
    ULONG(STDMETHODCALLTYPE *AddRef)(SiemProvider *);
    ULONG(STDMETHODCALLTYPE *Release)(SiemProvider *);
    HRESULT(STDMETHODCALLTYPE *Scan)(SiemProvider *, SiemAmsiStream *, int *);
    void(STDMETHODCALLTYPE *CloseSession)(SiemProvider *, ULONGLONG);
    HRESULT(STDMETHODCALLTYPE *DisplayName)(SiemProvider *, LPWSTR *);
} SiemProviderVtbl;
struct SiemProvider {
    const SiemProviderVtbl *lpVtbl;
    volatile LONG refs;
};

static HRESULT STDMETHODCALLTYPE prov_qi(SiemProvider *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (same_guid(riid, &IID_SiemUnknown) || same_guid(riid, &IID_SiemAntimalwareProvider)) {
        *ppv = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE prov_addref(SiemProvider *This) { return (ULONG)InterlockedIncrement(&This->refs); }

static ULONG STDMETHODCALLTYPE prov_release(SiemProvider *This) {
    LONG n = InterlockedDecrement(&This->refs);
    if (n == 0) {
        HeapFree(GetProcessHeap(), 0, This);
        InterlockedDecrement(&g_objects);
    }
    return (ULONG)n;
}

static ULONG name_attr(SiemAmsiStream *s, int attr, unsigned char *out) {
    ULONG got = 0;
    if (FAILED(s->lpVtbl->GetAttribute(s, attr, SIEM_MAX_NAME, out, &got)) || got > SIEM_MAX_NAME) return 0;
    /* drop the terminating NUL the attribute carries */
    while (got >= 2 && out[got - 1] == 0 && out[got - 2] == 0) got -= 2;
    return got & ~1u;
}

static HRESULT STDMETHODCALLTYPE prov_scan(SiemProvider *This, SiemAmsiStream *s, int *result) {
    unsigned char app[SIEM_MAX_NAME], name[SIEM_MAX_NAME];
    ULONG appLen, nameLen, got = 0, flags = 0;
    ULONGLONG size = 0, session = 0;
    unsigned char *addr = NULL, *req;
    DWORD content, total;
    (void)This;
    if (!result) return E_INVALIDARG;
    *result = AMSI_RES_NOT_DETECTED; /* fail open */
    if (!s) return S_OK;
    if (FAILED(s->lpVtbl->GetAttribute(s, AMSI_ATTR_CONTENT_SIZE, sizeof(size), (unsigned char *)&size, &got)) || size == 0)
        return S_OK;
    s->lpVtbl->GetAttribute(s, AMSI_ATTR_SESSION, sizeof(session), (unsigned char *)&session, &got);
    if (FAILED(s->lpVtbl->GetAttribute(s, AMSI_ATTR_CONTENT_ADDRESS, sizeof(addr), (unsigned char *)&addr, &got)))
        addr = NULL;
    appLen = name_attr(s, AMSI_ATTR_APP_NAME, app);
    nameLen = name_attr(s, AMSI_ATTR_CONTENT_NAME, name);
    content = size > SIEM_MAX_CONTENT ? SIEM_MAX_CONTENT : (DWORD)size;
    if (size > SIEM_MAX_CONTENT) flags |= 1;
    total = SIEM_HEADER + appLen + nameLen + content;
    req = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, total);
    if (!req) return S_OK;
    req[0] = 'S'; req[1] = 'A'; req[2] = 'M'; req[3] = 'I';
    put32(req + 4, 1);
    put32(req + 8, GetCurrentProcessId());
    put32(req + 12, appLen);
    put32(req + 16, nameLen);
    put32(req + 20, content);
    put32(req + 24, flags);
    put32(req + 28, 0);
    put64(req + 32, session);
    copy_bytes(req + SIEM_HEADER, app, appLen);
    copy_bytes(req + SIEM_HEADER + appLen, name, nameLen);
    if (addr) {
        copy_bytes(req + SIEM_HEADER + appLen + nameLen, addr, content);
    } else {
        ULONG off = 0, n;
        while (off < content) {
            n = 0;
            if (FAILED(s->lpVtbl->Read(s, off, content - off, req + SIEM_HEADER + appLen + nameLen + off, &n)) || n == 0) break;
            off += n;
        }
        if (off < content) {
            HeapFree(GetProcessHeap(), 0, req);
            return S_OK;
        }
    }
    if (ask_agent(req, total)) *result = AMSI_RES_DETECTED;
    HeapFree(GetProcessHeap(), 0, req);
    return S_OK;
}

static void STDMETHODCALLTYPE prov_close(SiemProvider *This, ULONGLONG session) {
    (void)This;
    (void)session;
}

static HRESULT STDMETHODCALLTYPE prov_name(SiemProvider *This, LPWSTR *out) {
    static const WCHAR n[] = L"SIEM Agent";
    LPWSTR p;
    (void)This;
    if (!out) return E_POINTER;
    p = (LPWSTR)CoTaskMemAlloc(sizeof(n));
    if (!p) return E_OUTOFMEMORY;
    copy_bytes((unsigned char *)p, (const unsigned char *)n, sizeof(n));
    *out = p;
    return S_OK;
}

static const SiemProviderVtbl g_provVtbl = {prov_qi, prov_addref, prov_release, prov_scan, prov_close, prov_name};

/* ---- class factory (static) ---- */
typedef struct SiemFactory SiemFactory;
typedef struct {
    HRESULT(STDMETHODCALLTYPE *QueryInterface)(SiemFactory *, REFIID, void **);
    ULONG(STDMETHODCALLTYPE *AddRef)(SiemFactory *);
    ULONG(STDMETHODCALLTYPE *Release)(SiemFactory *);
    HRESULT(STDMETHODCALLTYPE *CreateInstance)(SiemFactory *, IUnknown *, REFIID, void **);
    HRESULT(STDMETHODCALLTYPE *LockServer)(SiemFactory *, BOOL);
} SiemFactoryVtbl;
struct SiemFactory {
    const SiemFactoryVtbl *lpVtbl;
};

static HRESULT STDMETHODCALLTYPE fac_qi(SiemFactory *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (same_guid(riid, &IID_SiemUnknown) || same_guid(riid, &IID_SiemClassFactory)) {
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE fac_addref(SiemFactory *This) { (void)This; return 2; }
static ULONG STDMETHODCALLTYPE fac_release(SiemFactory *This) { (void)This; return 1; }

static HRESULT STDMETHODCALLTYPE fac_create(SiemFactory *This, IUnknown *outer, REFIID riid, void **ppv) {
    SiemProvider *p;
    HRESULT hr;
    (void)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    p = (SiemProvider *)HeapAlloc(GetProcessHeap(), 0, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->lpVtbl = &g_provVtbl;
    p->refs = 1;
    InterlockedIncrement(&g_objects);
    hr = prov_qi(p, riid, ppv);
    prov_release(p);
    return hr;
}

static HRESULT STDMETHODCALLTYPE fac_lock(SiemFactory *This, BOOL lock) {
    (void)This;
    if (lock) InterlockedIncrement(&g_objects);
    else InterlockedDecrement(&g_objects);
    return S_OK;
}

static const SiemFactoryVtbl g_facVtbl = {fac_qi, fac_addref, fac_release, fac_create, fac_lock};
static SiemFactory g_factory = {&g_facVtbl};

HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID *ppv) {
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!same_guid(rclsid, &CLSID_SiemAmsi)) return CLASS_E_CLASSNOTAVAILABLE;
    return fac_qi(&g_factory, riid, ppv);
}

HRESULT STDAPICALLTYPE DllCanUnloadNow(void) { return g_objects == 0 ? S_OK : S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(inst);
    return TRUE;
}
