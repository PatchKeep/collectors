package collect

import (
	"fmt"
	"io"
	"os"
	"time"
	"unicode/utf8"
)

const (
	pasteOn  = "\x1b[?2004h"
	pasteOff = "\x1b[?2004l"
)

func (u *termUI) enterRaw() {
	u.inPaste = false
	if u.rawActive || u.inFile == nil || !IsTerminal(u.inFile) {
		return
	}
	if restore, err := makeRaw(u.inFile); err == nil {
		u.rawRestore = restore
		u.rawActive = true
		if u.deco && u.out != nil {
			fmt.Fprint(u.out, pasteOn)
		}
	}
}

func (u *termUI) exitRaw() {
	u.inPaste = false
	if u.rawActive && u.rawRestore != nil {
		if u.deco && u.out != nil {
			fmt.Fprint(u.out, pasteOff)
		}
		u.rawRestore()
		u.rawRestore = nil
		u.rawActive = false
	}
}

const escLookaheadTimeout = 25 * time.Millisecond

// waitForEscContinuation reports whether u.in has follow-up bytes ready within
// a short bounded window so readKey can distinguish a standalone Esc keypress
// from an ANSI escape sequence split immediately after 0x1b.
func (u *termUI) waitForEscContinuation() bool {
	if u.escWait != nil {
		return u.escWait(escLookaheadTimeout)
	}
	if u.inFile != nil && u.in == u.inFile {
		return waitEscReadable(u.inFile, escLookaheadTimeout)
	}
	if f, ok := u.in.(*os.File); ok {
		return waitEscReadable(f, escLookaheadTimeout)
	}
	// Non-file readers (such as seqReader or bytes.Buffer in tests) return
	// immediately with either the next chunk or io.EOF.
	return true
}

// readKey decodes one keystroke (including ANSI arrow-key escape sequences)
// from u.in without any external dependencies, buffering burst/paste input on
// u.inBuf so multi-byte reads never drop trailing bytes.
func (u *termUI) readKey() (keyEvent, error) {
	for {
		if len(u.inBuf) == 0 {
			var buf [256]byte
			n, err := u.in.Read(buf[:])
			if n > 0 {
				u.inBuf = append(u.inBuf, buf[:n]...)
			}
			if len(u.inBuf) == 0 {
				if err != nil {
					return keyEvent{}, err
				}
				return keyEvent{}, io.EOF
			}
		}
		// If the buffer starts with an incomplete multi-byte UTF-8 rune, keep
		// reading until we have a full rune (at most 4 bytes) or EOF/error.
		for u.inBuf[0] >= utf8.RuneSelf && !utf8.FullRune(u.inBuf) {
			var buf [64]byte
			n, err := u.in.Read(buf[:])
			if n > 0 {
				u.inBuf = append(u.inBuf, buf[:n]...)
			}
			if err != nil {
				if !utf8.FullRune(u.inBuf) {
					r, size := utf8.DecodeRune(u.inBuf)
					if size <= 0 {
						size = 1
					}
					u.inBuf = u.inBuf[size:]
					return keyEvent{kind: keyRune, r: r}, nil
				}
				break
			}
			if n == 0 {
				break
			}
		}
		// If the buffer holds only a lone ESC (0x1b), peek briefly for a
		// continuation byte so an escape sequence split immediately after ESC
		// (e.g. "\x1b" + "[A" or "\x1b" + "[200~") is decoded as one sequence
		// while a standalone Esc keypress still returns keyBack promptly.
		if len(u.inBuf) == 1 && u.inBuf[0] == 27 && u.waitForEscContinuation() {
			var buf [64]byte
			n, _ := u.in.Read(buf[:])
			if n > 0 {
				u.inBuf = append(u.inBuf, buf[:n]...)
			}
		}
		ev, consumed, skip, needMore := parseNextKey(u.inBuf)
		if needMore {
			var buf [64]byte
			n, err := u.in.Read(buf[:])
			if n > 0 {
				u.inBuf = append(u.inBuf, buf[:n]...)
				continue
			}
			if err != nil || n == 0 {
				// Truncated escape sequence at EOF: discard it cleanly.
				u.inBuf = nil
				if err != nil {
					return keyEvent{}, err
				}
				return keyEvent{}, io.EOF
			}
		}
		if consumed <= 0 {
			consumed = 1
		}
		u.inBuf = u.inBuf[consumed:]
		if skip {
			continue
		}
		if ev.kind == keyPasteStart {
			u.inPaste = true
			continue
		}
		if ev.kind == keyPasteEnd {
			u.inPaste = false
			continue
		}
		if ev.kind == keyAbort || ev.kind == keyBack {
			u.inPaste = false
		}
		if u.inPaste && ev.kind == keyEnter {
			// Strip embedded/trailing CR/LF inside bracketed paste so pasting
			// a path with a trailing newline does not prematurely submit.
			continue
		}
		return ev, nil
	}
}
