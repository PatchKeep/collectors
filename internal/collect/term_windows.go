//go:build windows

package collect

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	termKernel32                   = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode             = termKernel32.NewProc("GetConsoleMode")
	procSetConsoleMode             = termKernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBufferInfo = termKernel32.NewProc("GetConsoleScreenBufferInfo")
	procWaitForSingleObject        = termKernel32.NewProc("WaitForSingleObject")
	procPeekConsoleInputW          = termKernel32.NewProc("PeekConsoleInputW")
	procReadConsoleInputW          = termKernel32.NewProc("ReadConsoleInputW")
)

const (
	winEnableProcessedInput            = 0x0001
	winEnableLineInput                 = 0x0002
	winEnableEchoInput                 = 0x0004
	winEnableVirtualTerminalInput      = 0x0200
	winEnableVirtualTerminalProcessing = 0x0004
	winWaitObject0                     = 0x00000000
	winKeyEvent                        = 0x0001
)

type winCoord struct {
	X, Y int16
}

type winSmallRect struct {
	Left, Top, Right, Bottom int16
}

type winConsoleScreenBufferInfo struct {
	Size              winCoord
	CursorPosition    winCoord
	Attributes        uint16
	Window            winSmallRect
	MaximumWindowSize winCoord
}

// winInputRecord matches Win32 INPUT_RECORD (20 bytes).
type winInputRecord struct {
	EventType uint16
	_         uint16
	Event     [16]byte
}

func (r winInputRecord) isReadableKeyDown() bool {
	if r.EventType != winKeyEvent {
		return false
	}
	keyDown := binary.LittleEndian.Uint32(r.Event[0:4])
	uChar := binary.LittleEndian.Uint16(r.Event[10:12])
	return keyDown != 0 && uChar != 0
}

// IsTerminal reports whether f refers to a Windows console handle.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r1 != 0
}

// enableVTOutput enables ENABLE_VIRTUAL_TERMINAL_PROCESSING on a Windows
// console output handle so ANSI cursor-up/clear-line redraws and colors work
// in Windows PowerShell 5.1 and Windows Terminal.
func enableVTOutput(f *os.File) (func(), bool) {
	if f == nil {
		return func() {}, false
	}
	var orig uint32
	r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&orig)))
	if r1 == 0 {
		return func() {}, false
	}
	if orig&winEnableVirtualTerminalProcessing != 0 {
		return func() {}, true
	}
	r1, _, _ = procSetConsoleMode.Call(f.Fd(), uintptr(orig|winEnableVirtualTerminalProcessing))
	if r1 == 0 {
		return func() {}, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_, _, _ = procSetConsoleMode.Call(f.Fd(), uintptr(orig))
		})
	}, true
}

// termWidth returns the Windows console window width in columns, or 0.
func termWidth(f *os.File) int {
	if f == nil {
		return 0
	}
	var info winConsoleScreenBufferInfo
	r1, _, _ := procGetConsoleScreenBufferInfo.Call(f.Fd(), uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return 0
	}
	w := int(info.Window.Right-info.Window.Left) + 1
	if w < 0 {
		return 0
	}
	return w
}

// termHeight returns the Windows console window height in rows, or 0.
func termHeight(f *os.File) int {
	if f == nil {
		return 0
	}
	var info winConsoleScreenBufferInfo
	r1, _, _ := procGetConsoleScreenBufferInfo.Call(f.Fd(), uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return 0
	}
	h := int(info.Window.Bottom-info.Window.Top) + 1
	if h < 0 {
		return 0
	}
	return h
}

// makeRaw switches a Windows console input handle into raw/VT input mode so
// arrow keys and single-keystroke menu navigation work in PowerShell and
// Windows Terminal, returning a function that restores the original mode.
func makeRaw(f *os.File) (func(), error) {
	if f == nil {
		return func() {}, errors.New("nil terminal handle")
	}
	var orig uint32
	r1, _, err := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&orig)))
	if r1 == 0 {
		return func() {}, err
	}
	raw := orig &^ (winEnableProcessedInput | winEnableLineInput | winEnableEchoInput)
	// Prefer VT input so arrow/escape sequences arrive as ANSI ESC[A/B/C/D.
	r1, _, err = procSetConsoleMode.Call(f.Fd(), uintptr(raw|winEnableVirtualTerminalInput))
	if r1 == 0 {
		// Fall back for legacy conhost without VT input support.
		r1, _, err = procSetConsoleMode.Call(f.Fd(), uintptr(raw))
		if r1 == 0 {
			return func() {}, err
		}
	}
	return func() {
		_, _, _ = procSetConsoleMode.Call(f.Fd(), uintptr(orig))
	}, nil
}

// waitReadable waits up to timeout for a readable key-down character event on a
// Windows console handle, discarding non-character records (key-up, focus,
// resize, mouse) so ReadConsoleW never blocks on spurious wakeups.
func waitReadable(f *os.File, timeout time.Duration) bool {
	if f == nil {
		return false
	}
	h := f.Fd()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		ms := uint32(0)
		if rem > 0 {
			ms = uint32(rem / time.Millisecond)
			if ms == 0 {
				ms = 1
			}
		}
		r1, _, _ := procWaitForSingleObject.Call(h, uintptr(ms))
		if r1 != winWaitObject0 {
			return false
		}
		var rec winInputRecord
		var n uint32
		r1, _, _ = procPeekConsoleInputW.Call(h, uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&n)))
		if r1 == 0 {
			// Not a console handle (e.g., pipe): readable since wait succeeded.
			return true
		}
		if n == 0 {
			if time.Now().After(deadline) {
				return false
			}
			continue
		}
		if rec.isReadableKeyDown() {
			return true
		}
		// Discard non-character / key-up / focus record and keep waiting.
		var discarded uint32
		_, _, _ = procReadConsoleInputW.Call(h, uintptr(unsafe.Pointer(&rec)), 1, uintptr(unsafe.Pointer(&discarded)))
		if time.Now().After(deadline) {
			return false
		}
	}
}

func waitEscReadable(f *os.File, timeout time.Duration) bool {
	if f == nil {
		return false
	}
	return waitReadable(f, timeout)
}
