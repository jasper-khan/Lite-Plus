package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jasper-khan/lite-plus-helper/jssender"
	"github.com/jasper-khan/lite-plus-helper/subtpl"
)

type ipcRequest struct {
	ID     string          `json:"id"`
	Token  string          `json:"token"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type ipcResponse struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

func main() {
	listenSpec := flag.String("listen", "tcp:127.0.0.1:0", "unix:<path> or tcp:<host:port>")
	flag.Parse()

	token := strings.TrimSpace(os.Getenv("LITE_HELPER_TOKEN"))
	ln, endpoint, cleanup, err := openListener(*listenSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lite-plus-helper listen failed: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	// Signal readiness to parent via a single JSON line on stdout.
	readyLine, _ := json.Marshal(map[string]string{"listen": endpoint})
	fmt.Println(string(readyLine))

	// Auto-exit when parent closes stdin (or crashes) or on signal.
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = ln.Close()
	}()
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, token)
	}
}

func openListener(spec string) (net.Listener, string, func(), error) {
	if path, ok := strings.CutPrefix(spec, "unix:"); ok {
		_ = os.Remove(path)
		ln, err := net.Listen("unix", path)
		if err != nil {
			return nil, "", nil, err
		}
		if err := os.Chmod(path, 0o600); err != nil {
			_ = ln.Close()
			_ = os.Remove(path)
			return nil, "", nil, err
		}
		return ln, "unix:" + path, func() {
			_ = ln.Close()
			_ = os.Remove(path)
		}, nil
	}
	addr := strings.TrimPrefix(spec, "tcp:")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", nil, err
	}
	return ln, "tcp:" + ln.Addr().String(), func() { _ = ln.Close() }, nil
}

func handleConn(conn net.Conn, expectedToken string) {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 1024*1024)
	line, err := reader.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req ipcRequest
	if err := json.Unmarshal(bytesTrimSpace(line), &req); err != nil {
		writeResp(conn, ipcResponse{OK: false, Error: "invalid request json: " + err.Error()})
		return
	}
	if expectedToken != "" && subtle.ConstantTimeCompare([]byte(req.Token), []byte(expectedToken)) != 1 {
		writeResp(conn, ipcResponse{ID: req.ID, OK: false, Error: "unauthorized"})
		return
	}
	result, callErr := dispatch(req.Method, req.Params)
	if callErr != nil {
		writeResp(conn, ipcResponse{ID: req.ID, OK: false, Error: callErr.Error()})
		return
	}
	writeResp(conn, ipcResponse{ID: req.ID, OK: true, Result: result})
}

func dispatch(method string, params json.RawMessage) (any, error) {
	switch method {
	case "ping":
		return map[string]bool{"pong": true}, nil
	case "js_sender.validate":
		var p struct {
			Script string `json:"script"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := jssender.Validate(p.Script); err != nil {
			return nil, err
		}
		return map[string]bool{"valid": true}, nil
	case "js_sender.send":
		var p struct {
			Script       string          `json:"script"`
			Mode         string          `json:"mode"`
			Message      string          `json:"message"`
			Title        string          `json:"title"`
			EventPayload json.RawMessage `json:"event_payload"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := jssender.Send(p.Script, p.Mode, p.Message, p.Title, p.EventPayload); err != nil {
			return nil, err
		}
		return map[string]bool{"sent": true}, nil
	case "subtpl.prepare":
		var p struct {
			Kind    string `json:"kind"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		out, err := subtpl.Prepare(p.Kind, p.Content)
		if err != nil {
			return nil, err
		}
		return map[string]string{"content": out}, nil
	case "subtpl.render":
		var p struct {
			Client   string          `json:"client"`
			Template subtpl.Template `json:"template"`
			Nodes    []subtpl.Node   `json:"nodes"`
			Extra    []string        `json:"extra"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return subtpl.Render(p.Client, p.Template, p.Nodes, p.Extra)
	case "subtpl.detect_target":
		var p struct {
			Target    string `json:"target"`
			Format    string `json:"format"`
			UserAgent string `json:"user_agent"`
			Fallback  string `json:"fallback"`
			Auto      bool   `json:"auto"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return subtpl.ResolveTarget(p.Target, p.Format, p.UserAgent, p.Fallback, p.Auto)
	default:
		return nil, fmt.Errorf("unknown method: %s", method)
	}
}

func writeResp(w io.Writer, resp ipcResponse) {
	b, _ := json.Marshal(resp)
	b = append(b, '\n')
	_, _ = w.Write(b)
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}
