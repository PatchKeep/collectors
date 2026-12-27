package collect

import (
	"os"
	"syscall"
	"time"
)

const (
	ioctlGetTermios = syscall.TCGETS
	ioctlSetTermios = syscall.TCSETS
)

// waitReadable waits up to timeout for f to become readable without blocking
// indefinitely, so background key listeners exit cleanly once pairing finishes.
func waitReadable(f *os.File, timeout time.Duration) bool {
	if f == nil {
		return true
	}
	fd := int(f.Fd())
	if fd < 0 || fd >= 1024 {
		return true
	}
	var rfds syscall.FdSet
	rfds.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	n, err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
	return err == nil && n > 0
}
