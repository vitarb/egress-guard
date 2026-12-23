package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	maxUDSFrameBytes = 32 * 1024 * 1024 // 32 MiB hard cap; oversized frames fail closed with explicit sanitize
	maxUDSConcurrent = 32
)

// readBoundedLine reads one LF-delimited JSON line up to maxBytes.
// Returns (line, oversized, err).
func readBoundedLine(r io.Reader, maxBytes int64) ([]byte, bool, error) {
	lr := io.LimitReader(r, maxBytes+1)
	br := bufio.NewReaderSize(lr, 64*1024)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	if int64(len(line)) > maxBytes {
		return nil, true, nil
	}
	if len(line) == 0 && errors.Is(err, io.EOF) {
		return nil, false, io.EOF
	}
	return line, false, nil
}

// ServePiUDS runs an ephemeral line-delimited JSON Unix socket server for sandboxed
// Pi cloud sessions so pii-private.toml stays strictly outside the bubblewrap namespace.
func (e *Engine) ServePiUDS(ctx context.Context, sockPath string) error {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	sem := make(chan struct{}, maxUDSConcurrent)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		sem <- struct{}{}
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
			}()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))

			line, oversized, rerr := readBoundedLine(c, maxUDSFrameBytes)
			if oversized {
				resp, _ := json.Marshal(PiHookResponse{
					Decision:      "sanitize",
					Reason:        "Blocked by egress-guard: payload exceeded 32 MiB scan limit",
					SanitizedText: "[REDACTED BY EGRESS-GUARD: payload exceeded 32 MiB scan limit]",
				})
				_, _ = c.Write(append(resp, '\n'))
				return
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					resp, _ := json.Marshal(PiHookResponse{
						Decision:      "block",
						Reason:        "egress-guard UDS read error",
						SanitizedText: "[REDACTED BY EGRESS-GUARD: UDS read error]",
					})
					_, _ = c.Write(append(resp, '\n'))
				}
				return
			}

			var req PiHookRequest
			if err := json.Unmarshal(line, &req); err != nil {
				resp, _ := json.Marshal(PiHookResponse{
					Decision:      "block",
					Reason:        "invalid JSON request to egress-guard UDS",
					SanitizedText: "[REDACTED BY EGRESS-GUARD: invalid JSON request]",
				})
				_, _ = c.Write(append(resp, '\n'))
				return
			}
			var resp PiHookResponse
			if strings.EqualFold(strings.TrimSpace(req.Harness), "opencode") {
				resp = e.HandleOpenCodeHook(req)
			} else {
				resp = e.HandlePiHook(req)
			}
			out, _ := json.Marshal(resp)
			_, _ = c.Write(append(out, '\n'))
		}(conn)
	}
}
