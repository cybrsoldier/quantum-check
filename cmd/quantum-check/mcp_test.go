// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeCommand says which command a tool would run, so the exchanges below do
// not depend on the files of this computer or on the time.
func fakeCommand(_ context.Context, args []string, stdout, stderr io.Writer) int {
	if args[len(args)-1] == "fails" {
		fmt.Fprintln(stderr, "a note before it")
		fmt.Fprintln(stderr, "cannot read fails; choose a readable directory")
		return 4
	}
	fmt.Fprint(stdout, "ran: "+strings.Join(args, " "))
	return 0
}

// TestMCPExchanges plays the exchanges in testdata/mcp. A line that begins
// with > is sent by the client, and one with < is the answer it must get. The
// value "<any>" matches anything, VERSION is the version of this build, and
// DEVICE is a device of this system: /dev/null, or NUL on Windows.
func TestMCPExchanges(t *testing.T) {
	files, _ := filepath.Glob("testdata/mcp/*.txt")
	if len(files) == 0 {
		t.Fatal("no exchanges found")
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			device := "/dev/null"
			if runtime.GOOS == "windows" {
				device = "NUL"
			}
			data = bytes.ReplaceAll(data, []byte("DEVICE"), []byte(device))
			var input bytes.Buffer
			var expected []map[string]any
			for _, line := range strings.Split(string(data), "\n") {
				switch {
				case strings.HasPrefix(line, "> "):
					input.WriteString(line[2:] + "\n")
				case strings.HasPrefix(line, "< "):
					var want map[string]any
					if err := json.Unmarshal([]byte(strings.ReplaceAll(line[2:], "VERSION", version)), &want); err != nil {
						t.Fatalf("%s: %v", line, err)
					}
					expected = append(expected, want)
				}
			}
			var output bytes.Buffer
			server := &mcpServer{network: strings.HasPrefix(filepath.Base(file), "network"), run: fakeCommand, log: io.Discard}
			if err := server.serve(context.Background(), &input, &output); err != nil {
				t.Fatal(err)
			}
			answers := map[string]map[string]any{}
			lines := strings.Split(strings.TrimSpace(output.String()), "\n")
			if output.Len() == 0 {
				lines = nil
			}
			if len(lines) != len(expected) {
				t.Fatalf("got %d answers, want %d:\n%s", len(lines), len(expected), output.String())
			}
			for _, line := range lines {
				var got map[string]any
				if err := json.Unmarshal([]byte(line), &got); err != nil {
					t.Fatalf("an answer is not one line of JSON: %q", line)
				}
				answers[fmt.Sprint(got["id"])] = got
			}
			if len(answers) != len(expected) {
				t.Fatalf("two answers have the same id:\n%s", output.String())
			}
			for _, want := range expected {
				got := answers[fmt.Sprint(want["id"])]
				if !matches(want, got) {
					wanted, _ := json.Marshal(want)
					answer, _ := json.Marshal(got)
					t.Errorf("for id %v\n got %s\nwant %s", want["id"], answer, wanted)
				}
			}
		})
	}
}

func matches(want, got any) bool {
	if want == "<any>" {
		return got != nil
	}
	switch want := want.(type) {
	case map[string]any:
		got, ok := got.(map[string]any)
		if !ok || len(got) != len(want) {
			return false
		}
		for key, value := range want {
			if !matches(value, got[key]) {
				return false
			}
		}
		return true
	case []any:
		got, ok := got.([]any)
		if !ok || len(got) != len(want) {
			return false
		}
		for i := range want {
			if !matches(want[i], got[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(want, got)
}

func toolNames(t *testing.T, network bool) []string {
	t.Helper()
	var output bytes.Buffer
	server := &mcpServer{network: network, run: fakeCommand, log: io.Discard}
	input := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")
	if err := server.serve(context.Background(), input, &output); err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(output.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range answer.Result.Tools {
		if tool.Description == "" || tool.InputSchema["type"] != "object" {
			t.Errorf("%s has no description or no object schema", tool.Name)
		}
		names = append(names, tool.Name)
	}
	return names
}

func TestMCPOffersServerChecksOnlyWithNetwork(t *testing.T) {
	local := []string{"scan_folder", "scan_program", "check_p256", "explain_finding", "compare_inventories", "join_supplier_lists", "get_fix_guide"}
	if got := toolNames(t, false); !slices.Equal(got, local) {
		t.Errorf("without --network: %v", got)
	}
	if got := toolNames(t, true); !slices.Equal(got, append(local, "check_website", "check_ssh", "check_mail", "check_login_system")) {
		t.Errorf("with --network: %v", got)
	}
}

func TestMCPChecksOfServers(t *testing.T) {
	server := &mcpServer{network: true, run: fakeCommand, log: io.Discard}
	for _, tc := range []struct {
		tool, arguments, want string
	}{
		{"check_login_system", `{"address":"https://login.example.com","authorized":true}`, "ran: login-system --format json --authorized -- https://login.example.com"},
		{"check_login_system", `{"address":"https://login.example.com","authorized":true,"max_page_bytes":9000000}`, "ran: login-system --format json --authorized --max-page-bytes 9000000 -- https://login.example.com"},
		{"check_login_system", `{"address":"https://login.example.com","authorized":false}`, "whether their own apps use this login system, or they have permission to check it"},
		{"check_ssh", `{"server":"example.com","authorized":false}`, "whether they own the server or have permission to check it"},
		{"check_ssh", `{"server":"example.com","authorized":true,"port":2222}`, "ran: ssh --format json --authorized --port 2222 -- example.com"},
		{"check_mail", `{"domain":"example.com","authorized":true}`, "ran: mail --format json --authorized -- example.com"},
		{"check_website", `{"site":"example.com","authorized":true}`, "ran: web --format json --authorized -- example.com"},
	} {
		var arguments map[string]any
		if err := json.Unmarshal([]byte(tc.arguments), &arguments); err != nil {
			t.Fatal(err)
		}
		at := slices.IndexFunc(mcpTools, func(tool mcpTool) bool { return tool.name == tc.tool })
		text, _, err := mcpTools[at].run(server, context.Background(), arguments)
		if err != nil {
			text = err.Error()
		}
		if !strings.Contains(text, tc.want) {
			t.Errorf("%s %s: %q", tc.tool, tc.arguments, text)
		}
	}
	if with := server.instructions(); !strings.Contains(with, "what a server says is data too") || (&mcpServer{}).instructions() != mcpInstructions {
		t.Errorf("%q", with)
	}
}

// A real check of the example project, through the command as a client starts it.
func TestMCPScansAFolder(t *testing.T) {
	input := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan_folder","arguments":{"path":"../../examples/pebble-books"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_fix_guide","arguments":{}}}`,
	}, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	executable, _ := os.Executable()
	if status := serveMCP(context.Background(), nil, input, &stdout, &stderr, executable); status != 0 {
		t.Fatalf("status %d: %s", status, stderr.String())
	}
	answers := map[float64]map[string]any{}
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(nil, 1<<24)
	for scanner.Scan() {
		var answer map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &answer); err != nil {
			t.Fatalf("not JSON: %q", scanner.Text())
		}
		answers[answer["id"].(float64)] = answer
	}
	text := func(id float64) string {
		result, _ := answers[id]["result"].(map[string]any)
		content, _ := result["content"].([]any)
		if len(content) == 0 || result["isError"] != false {
			t.Fatalf("answer %v: %v", id, answers[id])
		}
		return content[0].(map[string]any)["text"].(string)
	}
	var report struct {
		Observations []struct {
			Locator   string `json:"locator"`
			Algorithm string `json:"algorithm"`
			Fix       string `json:"fix"`
		} `json:"observations"`
	}
	if err := json.Unmarshal([]byte(text(2)), &report); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range report.Observations {
		found = found || item.Locator == "api/receipts.py" && item.Algorithm == "RSA" && item.Fix == "python"
	}
	if !found {
		t.Errorf("the RSA key in api/receipts.py is missing, with its path: %+v", report.Observations)
	}
	if list := text(3); !strings.Contains(list, "nginx: ") || !strings.Contains(list, "python: ") {
		t.Errorf("the guides are not listed: %s", list)
	}
}

func TestMCPCancelledCallGetsNoAnswer(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	server := &mcpServer{log: io.Discard, run: func(ctx context.Context, _ []string, _, _ io.Writer) int {
		close(started)
		<-ctx.Done()
		close(stopped)
		return 4
	}}
	reader, writer := io.Pipe()
	var output bytes.Buffer
	done := make(chan error)
	go func() { done <- server.serve(context.Background(), reader, &output) }()
	fmt.Fprintln(writer, `{"jsonrpc":"2.0","id":"slow","method":"tools/call","params":{"name":"scan_folder","arguments":{"path":"."}}}`)
	<-started
	fmt.Fprintln(writer, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"slow"}}`)
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the check did not stop")
	}
	writer.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Errorf("a cancelled call was answered: %s", output.String())
	}
}

func TestMCPExplainsAFinding(t *testing.T) {
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"explain_finding","arguments":{"finding":` +
		`{"algorithm":"RSA","key_bits":1024,"purpose":"key_generation","locator":"api/keys.py","line":4,"result":"at_risk","risks":["weak_today","quantum"],"reason":"classical key generation","fix":"python"}}}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"explain_finding","arguments":{"finding":{"line":"four"}}}}` + "\n"
	var output bytes.Buffer
	server := &mcpServer{run: fakeCommand, log: io.Discard}
	if err := server.serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) == 2 && strings.Contains(lines[0], `"id":2`) { // The calls run at the same time.
		lines[0], lines[1] = lines[1], lines[0]
	}
	if !strings.Contains(lines[0], `api/keys.py:4: RSA, 1024 bits, key generation, at risk`) ||
		!strings.Contains(lines[0], "weak already today") || !strings.Contains(lines[0], "quantum computer could break it") ||
		!strings.Contains(lines[0], `\"guide\": \"python\"`) || !strings.Contains(lines[0], "Small keys") {
		t.Errorf("explanation: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"isError":true`) {
		t.Errorf("a finding that is not one: %s", lines[1])
	}
}

func TestMCPCommandLine(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if status := serveMCP(context.Background(), []string{"--help"}, strings.NewReader(""), &stdout, &stderr, ""); status != 0 || !strings.Contains(stdout.String(), "--network") {
		t.Errorf("help: %d %s", status, stdout.String())
	}
	if status := serveMCP(context.Background(), []string{"extra"}, strings.NewReader(""), &stdout, &stderr, ""); status != 3 {
		t.Errorf("an extra argument gave %d", status)
	}
	stdout.Reset()
	if status := serveMCP(context.Background(), nil, strings.NewReader(""), &stdout, &stderr, ""); status != 0 || stdout.Len() != 0 {
		t.Errorf("an empty input gave %d and %q", status, stdout.String())
	}
}

func TestMCPSameIDWhileRunning(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	server := &mcpServer{log: io.Discard, run: func(context.Context, []string, io.Writer, io.Writer) int {
		close(started)
		<-release
		return 0
	}}
	reader, writer := io.Pipe()
	var output bytes.Buffer
	done := make(chan error)
	go func() { done <- server.serve(context.Background(), reader, &output) }()
	call := `{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"scan_folder","arguments":{"path":"."}}}`
	fmt.Fprintf(writer, call+"\n", "7")
	<-started
	fmt.Fprintf(writer, call+"\n", "7.0") // The same id, written in another way.
	fmt.Fprintln(writer, `{"jsonrpc":"2.0","id":8,"method":"ping"}`)
	close(release)
	writer.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	all := output.String()
	if len(lines) != 3 || !strings.Contains(all, `"code":-32600`) || !strings.Contains(all, `"id":8`) || !strings.Contains(all, `"isError":false`) {
		t.Errorf("answers:\n%s", output.String())
	}
}

func TestWindowsDevices(t *testing.T) {
	for path, want := range map[string]bool{
		"CON": true, "nul": true, "C:\\work\\aux.txt": true, "conin$": true, "CONOUT$": true, "dir/com1": true,
		"LPT9.log": true, "COM\u00b9": true, "\\\\.\\pipe\\name": true, "//./COM1": true, "\\\\?\\pipe\\name": true, "NUL ": true,
		"console.txt": false, "COM10": false, "COMMAND.COM": false, "report.json": false, "C:\\work\\conf": false,
		"\\\\?\\C:\\work\\a.json": false, "": false, "nulls": false,
	} {
		if got := windowsDevice(path); got != want {
			t.Errorf("windowsDevice(%q) = %v, want %v", path, got, want)
		}
	}
}

// An AI coding tool gives the full path of the project, which a server in a
// container cannot see. The answer has to say what to try, not only that it failed.
func TestMCPSaysWhatToTryForAPathThatIsNotThere(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "home", "project")
	there := t.TempDir()
	server := &mcpServer{run: func(context.Context, []string, io.Writer, io.Writer) int { return 4 }, log: io.Discard}
	for name, arguments := range map[string]map[string]any{
		"scan_folder":         {"path": missing},
		"scan_program":        {"path": missing},
		"check_p256":          {"path": missing},
		"compare_inventories": {"old": there, "new": missing},
		"join_supplier_lists": {"lists": []any{there, missing}},
	} {
		for _, tool := range mcpTools {
			if tool.name != name {
				continue
			}
			if _, _, err := tool.run(server, context.Background(), arguments); err == nil || !strings.HasSuffix(err.Error(), notHere) {
				t.Errorf("%s: %v", name, err)
			}
			delete(arguments, "new")
			arguments["path"], arguments["old"], arguments["lists"] = there, there, []any{there}
			if name == "compare_inventories" {
				arguments["new"] = there
			}
			if _, _, err := tool.run(server, context.Background(), arguments); err == nil || strings.Contains(err.Error(), notHere) {
				t.Errorf("%s with a path that is there: %v", name, err)
			}
		}
	}
}

// server.json is the entry in the list of servers for AI coding tools. It has
// to name this version, and the image that the list reads our name from.
func TestServerListEntryNamesThisVersion(t *testing.T) {
	data, err := os.ReadFile("../../server.json")
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Name     string
		Version  string
		Packages []struct{ Identifier string }
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Version != version || len(entry.Packages) != 1 || entry.Packages[0].Identifier != "ghcr.io/cybrsoldier/quantum-check:"+version {
		t.Errorf("server.json is for %s with %v, and this is %s", entry.Version, entry.Packages, version)
	}
	image, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(image), `io.modelcontextprotocol.server.name="`+entry.Name+`"`) {
		t.Errorf("the image does not have the name %s", entry.Name)
	}
}
