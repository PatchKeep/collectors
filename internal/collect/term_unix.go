//go:build darwin || linux

package collect

import (
	"os"
	"syscall"
	"time"
	"unsafe"
)

// IsTerminal reports whether f is a terminal: the terminal-attributes
// ioctl succeeds. A character device that is not a terminal, such as
// dev/null, is not one.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(ioctlGetTermios), uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

// enableVTOutput is a no-op on Unix, where ANSI support is governed by TERM.
func enableVTOutput(*os.File) (func(), bool) { return func() {}, false }

// termWidth is the terminal's columns, or 0.
func termWidth(f *os.File) int {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0
	}
	return int(ws.Col)
}

// termHeight is the terminal's rows, or 0.
func termHeight(f *os.File) int {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0
	}
	return int(ws.Row)
}

// makeRaw switches f into cbreak/raw input mode (disabling canonical line
// buffering, echo and signal generation while keeping output newline
// translation intact) and returns a function that restores the original
// terminal settings.
func makeRaw(f *os.File) (func(), error) {
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(ioctlGetTermios), uintptr(unsafe.Pointer(&orig))); errno != 0 {
		return func() {}, errno
	}
	raw := orig
	raw.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.ISIG | syscall.IEXTEN
	raw.Iflag &^= syscall.IXON | syscall.ICRNL
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(ioctlSetTermios), uintptr(unsafe.Pointer(&raw))); errno != 0 {
		return func() {}, errno
	}
	return func() {
		syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(ioctlSetTermios), uintptr(unsafe.Pointer(&orig)))
	}, nil
}

// waitEscReadable waits up to timeout for a follow-up byte after a lone ESC on
// f. Unlike waitReadable, it returns false when f is nil or out of select's fd
// range so standalone Esc never blocks indefinitely.
func waitEscReadable(f *os.File, timeout time.Duration) bool {
	if f == nil {
		return false
	}
	fd := int(f.Fd())
	if fd < 0 || fd >= 1024 {
		return false
	}
	return waitReadable(f, timeout)
}
