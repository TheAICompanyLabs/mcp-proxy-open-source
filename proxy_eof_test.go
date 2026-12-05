package main

import (
	"bytes"
	"io"
	"log"
	"strings"
	"testing"
)

type spyWriteCloser struct {
	bytes.Buffer
	closed bool
}

func (s *spyWriteCloser) Close() error {
	s.closed = true
	return nil
}

func TestHandleInboundReaderClosesServerStdinOnEOF(t *testing.T) {
	policyMu.Lock()
	activePolicies = map[string]Policy{
		"read_file": {Tool: "read_file", Action: "ALLOW", Message: "ok"},
	}
	policyMu.Unlock()

	input := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"README.md\"}}}\n"
	dst := &spyWriteCloser{}
	logger := log.New(io.Discard, "", 0)

	handleInboundReader(strings.NewReader(input), dst, nil, logger, true)

	if !dst.closed {
		t.Fatalf("expected serverStdin.Close() to be called on EOF")
	}
	if !strings.Contains(dst.String(), `"read_file"`) {
		t.Fatalf("expected allowed frame forwarded to serverStdin, got %q", dst.String())
	}
}
