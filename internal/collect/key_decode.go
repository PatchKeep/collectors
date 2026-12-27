package collect

import "unicode/utf8"

type keyKind int

const (
	keyNone keyKind = iota
	keyUp
	keyDown
	keyLeft
	keyRight
	keyPgUp
	keyPgDn
	keyEnter
	keySpace
	keyBack
	keyAbort
	keyRune
	keyBackspace
	keyTab
	keyClearLine
	keyPasteStart
	keyPasteEnd
)

type keyEvent struct {
	kind keyKind
	r    rune
}

func parseNextKey(b []byte) (ev keyEvent, consumed int, skip bool, needMore bool) {
	if len(b) == 0 {
		return keyEvent{}, 0, false, false
	}
	switch b[0] {
	case 3: // Ctrl-C
		return keyEvent{kind: keyAbort}, 1, false, false
	case 9: // Tab
		return keyEvent{kind: keyTab}, 1, false, false
	case 21: // Ctrl-U (clear line)
		return keyEvent{kind: keyClearLine}, 1, false, false
	case 13: // CR (or CRLF)
		if len(b) >= 2 && b[1] == 10 {
			return keyEvent{kind: keyEnter}, 2, false, false
		}
		return keyEvent{kind: keyEnter}, 1, false, false
	case 10: // LF
		return keyEvent{kind: keyEnter}, 1, false, false
	case ' ':
		return keyEvent{kind: keySpace}, 1, false, false
	case 127, 8: // Backspace / Delete
		return keyEvent{kind: keyBackspace}, 1, false, false
	case 27: // Escape or ANSI sequence
		if len(b) == 1 {
			return keyEvent{kind: keyBack}, 1, false, false
		}
		if b[1] == '[' {
			// CSI sequence: ESC [ <params 0x30..0x3f>* <intermediates 0x20..0x2f>* <final 0x40..0x7e>
			i := 2
			for i < len(b) && b[i] >= 0x20 && b[i] <= 0x3f {
				i++
			}
			if i < len(b) && b[i] >= 0x40 && b[i] <= 0x7e {
				seq := b[:i+1]
				consumed = i + 1
				switch string(seq) {
				case "\x1b[A":
					return keyEvent{kind: keyUp}, consumed, false, false
				case "\x1b[B":
					return keyEvent{kind: keyDown}, consumed, false, false
				case "\x1b[C":
					return keyEvent{kind: keyRight}, consumed, false, false
				case "\x1b[D":
					return keyEvent{kind: keyLeft}, consumed, false, false
				case "\x1b[5~":
					return keyEvent{kind: keyPgUp}, consumed, false, false
				case "\x1b[6~":
					return keyEvent{kind: keyPgDn}, consumed, false, false
				case "\x1b[200~":
					return keyEvent{kind: keyPasteStart}, consumed, false, false
				case "\x1b[201~":
					return keyEvent{kind: keyPasteEnd}, consumed, false, false
				default:
					return keyEvent{kind: keyNone}, consumed, false, false
				}
			}
			// Incomplete CSI sequence split across Reads: wait for more bytes (bounded).
			if i == len(b) && len(b) < 32 {
				return keyEvent{}, 0, false, true
			}
			return keyEvent{kind: keyNone}, len(b), false, false
		}
		if b[1] == 'O' {
			if len(b) < 3 {
				return keyEvent{}, 0, false, true
			}
			switch b[2] {
			case 'A':
				return keyEvent{kind: keyUp}, 3, false, false
			case 'B':
				return keyEvent{kind: keyDown}, 3, false, false
			case 'C':
				return keyEvent{kind: keyRight}, 3, false, false
			case 'D':
				return keyEvent{kind: keyLeft}, 3, false, false
			default:
				return keyEvent{kind: keyNone}, 3, false, false
			}
		}
		return keyEvent{kind: keyBack}, 1, false, false
	default:
		r, size := utf8.DecodeRune(b)
		if size <= 0 {
			size = 1
		}
		return keyEvent{kind: keyRune, r: r}, size, false, false
	}
}
