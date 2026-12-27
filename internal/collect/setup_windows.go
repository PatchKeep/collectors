//go:build windows

package collect

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	setupAdvapi32              = syscall.NewLazyDLL("advapi32.dll")
	setupKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procConvertStringSDToSDW   = setupAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetNamedSecurityInfoW  = setupAdvapi32.NewProc("GetNamedSecurityInfoW")
	procGetAclInformation      = setupAdvapi32.NewProc("GetAclInformation")
	procGetAce                 = setupAdvapi32.NewProc("GetAce")
	procEqualSid               = setupAdvapi32.NewProc("EqualSid")
	procConvertStringSidToSidW = setupAdvapi32.NewProc("ConvertStringSidToSidW")
	procCreateDirectoryW       = setupKernel32.NewProc("CreateDirectoryW")
	procLocalFree              = setupKernel32.NewProc("LocalFree")
)

const (
	winSDDLRevision1            = 1
	winSEFileObject             = 1
	winOwnerSecurityInformation = 0x00000001
	winDACLSecurityInformation  = 0x00000004
	winAclSizeInformation       = 2
	winAccessAllowedAceType     = 0
	winAccessDeniedAceType      = 1
	winTokenOwner               = 4
	winSIDLocalSystem           = "S-1-5-18"
	winSIDAdministrators        = "S-1-5-32-544"
)

type winTokenOwnerInfo struct {
	Owner *syscall.SID
}

type winSecurityAttributes struct {
	Length             uint32
	SecurityDescriptor uintptr
	InheritHandle      uint32
}

type winACLSizeInfo struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type winAccessAllowedAceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
	Mask     uint32
	SidStart uint32
}

func isWindowsReparsePoint(info os.FileInfo) bool {
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return true
	}
	if sys, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return sys.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

// mkdirPrivate creates a Windows directory with a protected DACL granting full
// control only to the current user's explicit SID, SYSTEM, and Administrators.
func mkdirPrivate(path string) error {
	curSID, err := currentProcessUserSID()
	if err != nil || curSID == nil {
		return errSetupDir
	}
	sidStr, err := curSID.String()
	if err != nil || sidStr == "" {
		return errSetupDir
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// Explicit owner (curSID) + protected DACL (no inheritance): current user SID,
	// LocalSystem, Administrators only. Setting O:<curSID> ensures elevated
	// Administrator tokens do not leave Owner as BUILTIN\Administrators.
	sddlStr := fmt.Sprintf("O:%sD:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", sidStr, sidStr)
	sddl, err := syscall.UTF16PtrFromString(sddlStr)
	if err != nil {
		return err
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddl)),
		winSDDLRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return callErr
	}
	defer procLocalFree.Call(sd)

	sa := winSecurityAttributes{
		Length:             uint32(unsafe.Sizeof(winSecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	r1, _, callErr = procCreateDirectoryW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&sa)),
	)
	if r1 == 0 {
		if callErr == syscall.ERROR_ALREADY_EXISTS {
			return os.ErrExist
		}
		return callErr
	}
	return nil
}

func currentProcessUserSID() (*syscall.SID, error) {
	var token syscall.Token
	if err := syscall.OpenProcessToken(syscall.Handle(^uintptr(0)), syscall.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid, nil
}

func currentProcessOwnerSID() (*syscall.SID, error) {
	var token syscall.Token
	if err := syscall.OpenProcessToken(syscall.Handle(^uintptr(0)), syscall.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	const maxTokenInfoBytes = 64 << 10
	var n uint32 = 64
	for {
		buf := make([]byte, n)
		err := syscall.GetTokenInformation(token, winTokenOwner, &buf[0], uint32(len(buf)), &n)
		if err == nil {
			if len(buf) < int(unsafe.Sizeof(winTokenOwnerInfo{})) {
				return nil, syscall.ERROR_INSUFFICIENT_BUFFER
			}
			return (*winTokenOwnerInfo)(unsafe.Pointer(&buf[0])).Owner, nil
		}
		if err != syscall.ERROR_INSUFFICIENT_BUFFER || n <= uint32(len(buf)) || n > maxTokenInfoBytes {
			return nil, err
		}
	}
}

func sidMatches(a, b uintptr) bool {
	if a == 0 || b == 0 {
		return false
	}
	r1, _, _ := procEqualSid.Call(a, b)
	return r1 != 0
}

func sidMatchesGo(goSID *syscall.SID, nativeSID uintptr) bool {
	if goSID == nil || nativeSID == 0 {
		return false
	}
	r1, _, _ := procEqualSid.Call(uintptr(unsafe.Pointer(goSID)), nativeSID)
	runtime.KeepAlive(goSID)
	return r1 != 0
}

func stringToSID(s string) (uintptr, func(), bool) {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return 0, func() {}, false
	}
	var sid uintptr
	r1, _, _ := procConvertStringSidToSidW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&sid)))
	if r1 == 0 || sid == 0 {
		return 0, func() {}, false
	}
	return sid, func() { _, _, _ = procLocalFree.Call(sid) }, true
}

// verifyPrivateDir checks that path/info is a real non-reparse Windows
// directory owned by the current user whose DACL grants access only to the
// current user, LocalSystem, or Administrators. Fails closed on any unknown or
// conditional access-granting ACE type.
func verifyPrivateDir(path string, info os.FileInfo) bool {
	if !info.IsDir() || isWindowsReparsePoint(info) {
		return false
	}
	curSID, err := currentProcessUserSID()
	if err != nil || curSID == nil {
		return false
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	var ownerSID, dacl, sd uintptr
	r1, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		winSEFileObject,
		winOwnerSecurityInformation|winDACLSecurityInformation,
		uintptr(unsafe.Pointer(&ownerSID)),
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 || sd == 0 {
		return false
	}
	defer procLocalFree.Call(sd)

	sysSID, freeSys, okSys := stringToSID(winSIDLocalSystem)
	defer freeSys()
	admSID, freeAdm, okAdm := stringToSID(winSIDAdministrators)
	defer freeAdm()
	if !okSys || !okAdm {
		return false
	}

	// Reject NULL DACL (grants full access to Everyone) and non-owner dirs.
	// When running under an elevated Administrator or LocalSystem token, also
	// accept a pre-existing directory whose owner matches the process's own
	// default TokenOwner (Administrators or LocalSystem) while still enforcing
	// the strict private DACL check below.
	ownerOK := sidMatchesGo(curSID, ownerSID)
	if !ownerOK {
		if tokOwner, err := currentProcessOwnerSID(); err == nil && tokOwner != nil {
			if (sidMatchesGo(tokOwner, admSID) || sidMatchesGo(tokOwner, sysSID)) && sidMatchesGo(tokOwner, ownerSID) {
				ownerOK = true
			}
		}
	}
	if dacl == 0 || !ownerOK {
		return false
	}
	var aclInfo winACLSizeInfo
	r1, _, _ = procGetAclInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&aclInfo)),
		unsafe.Sizeof(aclInfo),
		winAclSizeInformation,
	)
	if r1 == 0 {
		return false
	}
	for i := uint32(0); i < aclInfo.AceCount; i++ {
		var acePtr uintptr
		r1, _, _ = procGetAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
		if r1 == 0 || acePtr == 0 {
			return false
		}
		hdr := (*winAccessAllowedAceHeader)(unsafe.Pointer(acePtr))
		switch hdr.AceType {
		case winAccessDeniedAceType:
			// Explicit deny ACEs only restrict access.
			continue
		case winAccessAllowedAceType:
			trustee := acePtr + unsafe.Offsetof(hdr.SidStart)
			if !sidMatchesGo(curSID, trustee) &&
				!sidMatches(trustee, sysSID) &&
				!sidMatches(trustee, admSID) {
				return false
			}
		default:
			// Fail closed on conditional (XA) or any other ACE type.
			return false
		}
	}
	return true
}

func isSafeHelperDir(info os.FileInfo) bool {
	return info.IsDir() && !isWindowsReparsePoint(info)
}

func ensureSafeHelperDir(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && isSafeHelperDir(info)
}

func isSafeHelperFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && !isWindowsReparsePoint(info)
}

// syncDir is a no-op on Windows because FlushFileBuffers fails with
// ERROR_ACCESS_DENIED on read-only directory handles; writeAtomic already
// fsyncs the temporary file before atomic rename.
func syncDir(string) error {
	return nil
}
