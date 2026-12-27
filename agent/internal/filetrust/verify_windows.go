//go:build windows

package filetrust

import (
	"encoding/hex"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/siem-platform/agent/internal/authenticode"
)

const canVerify = true

// WinVerifyTrust results that decide the status (winerror.h).
const (
	trustENoSignature      = 0x800B0100 // TRUST_E_NOSIGNATURE
	trustEBadDigest        = 0x80096010 // TRUST_E_BAD_DIGEST: changed after signing
	trustEExplicitDistrust = 0x800B0111 // TRUST_E_EXPLICIT_DISTRUST: Disallowed store
	certERevoked           = 0x800B010C // CERT_E_REVOKED (from a cached CRL)
	trustESubjectForm      = 0x800B0003 // TRUST_E_SUBJECT_FORM_UNKNOWN: not a signable file
	trustEProviderUnknown  = 0x800B0001 // TRUST_E_PROVIDER_UNKNOWN
)

var (
	modwintrust                              = windows.NewLazySystemDLL("wintrust.dll")
	procCryptCATAdminAcquireContext2         = modwintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext          = modwintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle2 = modwintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogFromHash     = modwintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatalogContext   = modwintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatalogInfoFromContext       = modwintrust.NewProc("CryptCATCatalogInfoFromContext")
)

// winTrustCatalogInfo is WINTRUST_CATALOG_INFO.
type winTrustCatalogInfo struct {
	Size                 uint32
	CatalogVersion       uint32
	CatalogFilePath      *uint16
	MemberTag            *uint16
	MemberFilePath       *uint16
	MemberFile           windows.Handle
	CalculatedFileHash   *byte
	CalculatedFileHashSz uint32
	CatalogContext       uintptr
	CatAdmin             windows.Handle
}

// catalogInfo is CATALOG_INFO.
type catalogInfo struct {
	Size        uint32
	CatalogFile [windows.MAX_PATH]uint16
}

// verifyFile checks the file's embedded signature, then the catalogs.
func verifyFile(path string) (status, publisher string) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", ""
	}
	res := winVerify(windows.WTD_CHOICE_FILE, unsafe.Pointer(&windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: p16,
	}))
	if res != trustENoSignature {
		status = classify(res)
		if s, err := authenticode.ReadFile(path); err == nil {
			publisher = s.Publisher
		}
		return status, publisher
	}
	if inCatalog(path, p16) {
		return StatusCatalog, ""
	}
	return StatusUnsigned, ""
}

func classify(res uint32) string {
	switch res {
	case 0:
		return StatusVerified
	case trustEBadDigest, trustEExplicitDistrust, certERevoked:
		return StatusInvalid
	case trustESubjectForm, trustEProviderUnknown:
		return "" // not a file WinVerifyTrust can judge: fall back to the embedded parse
	}
	return StatusUntrusted
}

// winVerify runs WinVerifyTrust (generic Authenticode policy) without UI,
// online revocation or URL retrieval, and closes its state.
func winVerify(choice uint32, info unsafe.Pointer) uint32 {
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     choice,
		FileOrCatalogOrBlobOrSgnrOrCert: info,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
	err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if err == nil {
		return 0
	}
	if e, ok := err.(windows.Errno); ok {
		return uint32(e)
	}
	return 1
}

// inCatalog reports a file whose hash a system catalog lists and whose
// catalog verifies. SHA-256 catalogs first (Windows 8 and later), then SHA-1.
func inCatalog(path string, p16 *uint16) bool {
	if procCryptCATAdminAcquireContext2.Find() != nil {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	for _, alg := range []string{"SHA256", "SHA1"} {
		if catalogVerifies(windows.Handle(f.Fd()), p16, alg) {
			return true
		}
		if _, err := f.Seek(0, 0); err != nil {
			return false
		}
	}
	return false
}

func catalogVerifies(file windows.Handle, p16 *uint16, alg string) bool {
	alg16, _ := windows.UTF16PtrFromString(alg)
	var admin windows.Handle
	if r, _, _ := procCryptCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&admin)), 0,
		uintptr(unsafe.Pointer(alg16)), 0, 0); r == 0 {
		return false
	}
	defer procCryptCATAdminReleaseContext.Call(uintptr(admin), 0)

	var size uint32 = 64
	hash := make([]byte, size)
	if r, _, _ := procCryptCATAdminCalcHashFromFileHandle2.Call(uintptr(admin), uintptr(file),
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 || size == 0 || size > 64 {
		return false
	}
	hash = hash[:size]
	cat, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(uintptr(admin), uintptr(unsafe.Pointer(&hash[0])),
		uintptr(size), 0, 0)
	if cat == 0 {
		return false
	}
	defer procCryptCATAdminReleaseCatalogContext.Call(uintptr(admin), cat, 0)
	ci := catalogInfo{Size: uint32(unsafe.Sizeof(catalogInfo{}))}
	if r, _, _ := procCryptCATCatalogInfoFromContext.Call(cat, uintptr(unsafe.Pointer(&ci)), 0); r == 0 {
		return false
	}
	tag16, _ := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	res := winVerify(windows.WTD_CHOICE_CATALOG, unsafe.Pointer(&winTrustCatalogInfo{
		Size:                 uint32(unsafe.Sizeof(winTrustCatalogInfo{})),
		CatalogFilePath:      &ci.CatalogFile[0],
		MemberTag:            tag16,
		MemberFilePath:       p16,
		MemberFile:           file,
		CalculatedFileHash:   &hash[0],
		CalculatedFileHashSz: size,
		CatAdmin:             admin,
	}))
	return res == 0
}

// readZone reads the file's Zone.Identifier stream.
func readZone(path string) (int, string, string) {
	f, err := os.Open(path + ":Zone.Identifier")
	if err != nil {
		return ZoneNone, "", ""
	}
	defer f.Close()
	buf := make([]byte, 16<<10)
	n, _ := f.Read(buf)
	return ParseZoneIdentifier(buf[:n])
}
