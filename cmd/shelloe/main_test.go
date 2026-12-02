package main

import (
	"slices"
	"testing"
)

func TestKeyLinesSkipsBlankLinesAndComments(t *testing.T) {
	tests := []struct {
		name string
		data string
		want []string
	}{
		{"one line", "sk-ecdsa a\n", []string{"sk-ecdsa a"}},
		{"no newline at the end", "sk-ecdsa a\nsk-ecdsa b", []string{"sk-ecdsa a", "sk-ecdsa b"}},
		{"blank lines", "\nsk-ecdsa a\n\n  \t\nsk-ecdsa b\n\n", []string{"sk-ecdsa a", "sk-ecdsa b"}},
		{"lines starting with #", "# the keys\nsk-ecdsa a\n  # an indented comment\n#sk-ecdsa b\n", []string{"sk-ecdsa a"}},
		{"surrounding spaces", "  sk-ecdsa a comment  \n\tsk-ecdsa b\t\n", []string{"sk-ecdsa a comment", "sk-ecdsa b"}},
		{"CRLF line endings", "# keys\r\nsk-ecdsa a\r\n\r\nsk-ecdsa b\r\n", []string{"sk-ecdsa a", "sk-ecdsa b"}},
		{"no keys", "# no keys yet\n\n", nil},
		{"empty", "", nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := keyLines([]byte(test.data)); !slices.Equal(got, test.want) {
				t.Errorf("keyLines(%q) = %q, want %q", test.data, got, test.want)
			}
		})
	}
}
