//go:build windows

package collect

import (
	"fmt"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

// TestWindowsTaskSchedulerACLValidation verifies on native Windows that
// buildWindowsTaskSchedulerScript accepts a mkdirPrivate directory and rejects
// an ACL-open directory granting Authenticated Users access.
func TestWindowsTaskSchedulerACLValidation(t *testing.T) {
	privDir := filepath.Join(t.TempDir(), "my-app-deadbeef")
	if err := mkdirPrivate(privDir); err != nil {
		t.Fatalf("mkdirPrivate: %v", err)
	}
	src := localSource{name: "my-app-deadbeef", folder: privDir, cfgPath: filepath.Join(privDir, "source.json")}
	if _, _, _, err := buildWindowsTaskSchedulerScript(`C:\patkp.exe`, src, "npm", `C:\repo`, "daily"); err != nil {
		t.Fatalf("expected mkdirPrivate dir to pass buildWindowsTaskSchedulerScript: %v", err)
	}

	curSID, err := currentProcessUserSID()
	if err != nil {
		t.Fatalf("currentProcessUserSID: %v", err)
	}
	sidStr, err := curSID.String()
	if err != nil {
		t.Fatalf("curSID.String: %v", err)
	}
	openDir := filepath.Join(t.TempDir(), "open-au-dir")
	openSDDL := fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)", sidStr)
	sddlPtr, err := syscall.UTF16PtrFromString(openSDDL)
	if err != nil {
		t.Fatal(err)
	}
	var openSD uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(sddlPtr)), winSDDLRevision1, uintptr(unsafe.Pointer(&openSD)), 0)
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
	openSrc := localSource{name: "open-12345678", folder: openDir, cfgPath: filepath.Join(openDir, "source.json")}
	if _, _, _, err := buildWindowsTaskSchedulerScript(`C:\patkp.exe`, openSrc, "npm", `C:\repo`, "daily"); err == nil {
		t.Fatalf("expected ACL-open directory granting AU to fail buildWindowsTaskSchedulerScript")
	}
}
