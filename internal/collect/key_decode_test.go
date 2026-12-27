package collect

import "testing"

func TestParseNextKey(t *testing.T) {
	cases := []struct {
		input    string
		event    keyEvent
		consumed int
		needMore bool
	}{
		{"", keyEvent{}, 0, false},
		{"\x03", keyEvent{kind: keyAbort}, 1, false},
		{"\t", keyEvent{kind: keyTab}, 1, false},
		{"\x15", keyEvent{kind: keyClearLine}, 1, false},
		{"\r", keyEvent{kind: keyEnter}, 1, false},
		{"\r\n", keyEvent{kind: keyEnter}, 2, false},
		{"\n", keyEvent{kind: keyEnter}, 1, false},
		{" ", keyEvent{kind: keySpace}, 1, false},
		{"\x7f", keyEvent{kind: keyBackspace}, 1, false},
		{"\x08", keyEvent{kind: keyBackspace}, 1, false},

		// Consume only the current key, leaving any following text buffered.
		{"\x1b", keyEvent{kind: keyBack}, 1, false},
		{"\x1bx", keyEvent{kind: keyBack}, 1, false},
		{"\x1b[Aq", keyEvent{kind: keyUp}, 3, false},
		{"\x1b[B", keyEvent{kind: keyDown}, 3, false},
		{"\x1b[C", keyEvent{kind: keyRight}, 3, false},
		{"\x1b[D", keyEvent{kind: keyLeft}, 3, false},
		{"\x1b[5~", keyEvent{kind: keyPgUp}, 4, false},
		{"\x1b[6~", keyEvent{kind: keyPgDn}, 4, false},
		{"\x1b[200~", keyEvent{kind: keyPasteStart}, 6, false},
		{"\x1b[201~", keyEvent{kind: keyPasteEnd}, 6, false},
		{"\x1bOA", keyEvent{kind: keyUp}, 3, false},
		{"\x1bOB", keyEvent{kind: keyDown}, 3, false},
		{"\x1bOC", keyEvent{kind: keyRight}, 3, false},
		{"\x1bOD", keyEvent{kind: keyLeft}, 3, false},

		// Incomplete sequences request more bytes up to the 32-byte CSI limit.
		{"\x1bO", keyEvent{}, 0, true},
		{"\x1b[", keyEvent{}, 0, true},
		{"\x1b[11111111111111111111111111111", keyEvent{}, 0, true},
		{"\x1b[123456789012345678901234567890", keyEvent{kind: keyNone}, 32, false},
		{"\x1bOZ", keyEvent{kind: keyNone}, 3, false},
		{"\x1b[Z", keyEvent{kind: keyNone}, 3, false},
		{"\x1b[\x01", keyEvent{kind: keyNone}, 3, false},
		{"\x1b[1;2Aq", keyEvent{kind: keyNone}, 6, false},

		// The reader buffers split UTF-8 before calling the decoder.
		{"x", keyEvent{kind: keyRune, r: 'x'}, 1, false},
		{"日", keyEvent{kind: keyRune, r: '日'}, 3, false},
		{"\xff", keyEvent{kind: keyRune, r: '\ufffd'}, 1, false},
		{"\xe6", keyEvent{kind: keyRune, r: '\ufffd'}, 1, false},
	}
	for _, tc := range cases {
		b := []byte(tc.input)
		event, consumed, skip, needMore := parseNextKey(b)
		if event != tc.event || consumed != tc.consumed || skip || needMore != tc.needMore {
			t.Errorf("parseNextKey(%q) = (%+v, %d, %t, %t), want (%+v, %d, false, %t)",
				tc.input, event, consumed, skip, needMore, tc.event, tc.consumed, tc.needMore)
		}
		if string(b) != tc.input {
			t.Errorf("parseNextKey changed input from %q to %q", tc.input, b)
		}
	}
}
