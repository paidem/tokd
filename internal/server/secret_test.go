package server

import "testing"

func TestNormalizeSecret(t *testing.T) {
	cases := []struct{ in, want string }{
		{"abcdefghijklmnop", "abcdefghijklmnop"},
		{"abcdefghijklmnop\r\n", "abcdefghijklmnop"},
		{"\r\n", ""},
		{"", ""},
		// what a browser submits for a key pasted into the textarea
		{"-----BEGIN KEY-----\r\nAAAA\r\nBBBB\r\n-----END KEY-----\r\n", "-----BEGIN KEY-----\nAAAA\nBBBB\n-----END KEY-----\n"},
		{"-----BEGIN KEY-----\r\nAAAA\r\n-----END KEY-----", "-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n"},
		{"-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n\n", "-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n"},
		{"line1\rline2", "line1\nline2\n"},
	}
	for _, c := range cases {
		if got := normalizeSecret(c.in); got != c.want {
			t.Errorf("normalizeSecret(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
