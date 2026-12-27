//go:build windows

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

func TestWindowsMkdirPrivateAndVerify(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "priv-source")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatalf("mkdirPrivate failed: %v", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("Lstat failed: %v", err)
	}
	if !verifyPrivateDir(dir, info) {
		t.Fatalf("verifyPrivateDir rejected freshly created mkdirPrivate dir %s", dir)
	}
}

func TestWindowsVerifyPrivateDirRejectsConditionalAllowACE(t *testing.T) {
	curSID, err := currentProcessUserSID()
	if err != nil {
		t.Fatalf("currentProcessUserSID: %v", err)
	}
	sidStr, err := curSID.String()
	if err != nil {
		t.Fatalf("curSID.String: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "cond-ace")
	// Protected DACL with an inheritable conditional allow ACE (XA) for Authenticated Users.
	sddlStr := fmt.Sprintf("D:P(A;OICI;FA;;;%s)(XA;OICI;FR;;;AU;(1 == 1))", sidStr)
	sddl, err := syscall.UTF16PtrFromString(sddlStr)
	if err != nil {
		t.Fatal(err)
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddl)),
		winSDDLRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		t.Fatalf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %v", callErr)
	}
	defer procLocalFree.Call(sd)
	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	sa := winSecurityAttributes{
		Length:             uint32(unsafe.Sizeof(winSecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	r1, _, callErr = procCreateDirectoryW.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&sa)))
	if r1 == 0 {
		t.Fatalf("CreateDirectoryW failed: %v", callErr)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if verifyPrivateDir(dir, info) {
		t.Fatalf("verifyPrivateDir must reject directory with conditional allow ACE (XA)")
	}
}

func TestWindowsMkdirPrivateSetsExplicitUserOwnerAndAdminFallbackRejectsOpenDACL(t *testing.T) {
	curSID, err := currentProcessUserSID()
	if err != nil {
		t.Fatalf("currentProcessUserSID: %v", err)
	}
	sidStr, err := curSID.String()
	if err != nil {
		t.Fatalf("curSID.String: %v", err)
	}

	// 1. Directory created by mkdirPrivate must always be explicitly owned by curSID
	// (even when running in an elevated Administrator shell where default TokenOwner is BA).
	dir := filepath.Join(t.TempDir(), "explicit-owner")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatalf("mkdirPrivate failed: %v", err)
	}
	pathPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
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
		t.Fatalf("GetNamedSecurityInfoW failed: %d", r1)
	}
	defer procLocalFree.Call(sd)
	if !sidMatchesGo(curSID, ownerSID) {
		t.Fatalf("mkdirPrivate dir owner did not match currentProcessUserSID")
	}

	// 2. A directory with default owner (TokenOwner: BA when elevated, curSID otherwise)
	// and a strict private DACL {curSID, SY, BA} must pass verifyPrivateDir.
	privAdminDir := filepath.Join(t.TempDir(), "default-owner-private")
	privAdminSDDL := fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", sidStr)
	sddlPrivPtr, err := syscall.UTF16PtrFromString(privAdminSDDL)
	if err != nil {
		t.Fatal(err)
	}
	var privAdminSD uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(sddlPrivPtr)), winSDDLRevision1, uintptr(unsafe.Pointer(&privAdminSD)), 0)
	if r1 == 0 {
		t.Fatalf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %v", callErr)
	}
	defer procLocalFree.Call(privAdminSD)
	privAdminPathPtr, err := syscall.UTF16PtrFromString(privAdminDir)
	if err != nil {
		t.Fatal(err)
	}
	saPriv := winSecurityAttributes{Length: uint32(unsafe.Sizeof(winSecurityAttributes{})), SecurityDescriptor: privAdminSD}
	r1, _, callErr = procCreateDirectoryW.Call(uintptr(unsafe.Pointer(privAdminPathPtr)), uintptr(unsafe.Pointer(&saPriv)))
	if r1 == 0 {
		t.Fatalf("CreateDirectoryW failed: %v", callErr)
	}
	privAdminInfo, err := os.Lstat(privAdminDir)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPrivateDir(privAdminDir, privAdminInfo) {
		t.Fatalf("verifyPrivateDir rejected private dir with process default TokenOwner")
	}

	// 3. A directory granting access to Authenticated Users (AU) must ALWAYS be
	// rejected, even when owned by the process's default TokenOwner (including elevated BA).
	openDir := filepath.Join(t.TempDir(), "admin-open")
	openSDDL := fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)", sidStr)
	sddlPtr, err := syscall.UTF16PtrFromString(openSDDL)
	if err != nil {
		t.Fatal(err)
	}
	var openSD uintptr
	r1, _, callErr = procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(sddlPtr)), winSDDLRevision1, uintptr(unsafe.Pointer(&openSD)), 0)
	if r1 == 0 {
		t.Fatalf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %v", callErr)
	}
	defer procLocalFree.Call(openSD)
	openPathPtr, err := syscall.UTF16PtrFromString(openDir)
	if err != nil {
		t.Fatal(err)
	}
	sa := winSecurityAttributes{Length: uint32(unsafe.Sizeof(winSecurityAttributes{})), SecurityDescriptor: openSD}
	r1, _, callErr = procCreateDirectoryW.Call(uintptr(unsafe.Pointer(openPathPtr)), uintptr(unsafe.Pointer(&sa)))
	if r1 == 0 {
		t.Fatalf("CreateDirectoryW failed: %v", callErr)
	}
	openInfo, err := os.Lstat(openDir)
	if err != nil {
		t.Fatal(err)
	}
	if verifyPrivateDir(openDir, openInfo) {
		t.Fatalf("verifyPrivateDir must reject directory granting access to Authenticated Users")
	}
}
