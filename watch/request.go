// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
)

// A request is the start of a web request, as the program wrote it. The parts
// that this check does not need stay as they are, byte for byte.
type request struct {
	method, target, version string
	fields                  [][]byte // Whole lines.
}

// longestHead only keeps a broken program from filling the memory. Servers take
// far less: often 8 KiB, and 1 MiB at most in the ones that we know.
const longestHead = 16 << 20

var errRequest = errors.New("this is no web request")

func readRequest(in *bufio.Reader) (*request, error) {
	out, size := &request{}, 0
	for {
		line, err := readLine(in, longestHead-size)
		if err != nil {
			return nil, err
		}
		size += len(line)
		text := bytes.TrimRight(line, "\r\n")
		switch {
		case out.method != "" && len(text) == 0:
			return out, nil
		case out.method != "":
			out.fields = append(out.fields, line)
		case len(text) != 0: // Empty lines before a request are allowed (RFC 9112, section 2.2).
			method, rest, _ := strings.Cut(string(text), " ")
			end := strings.LastIndexByte(rest, ' ')
			if method == "" || end <= 0 || !strings.HasPrefix(rest[end+1:], "HTTP/1.") {
				return nil, errRequest
			}
			out.method, out.target, out.version = method, rest[:end], rest[end+1:]
		}
	}
}

// readLine gives one line with its end.
func readLine(in *bufio.Reader, room int) ([]byte, error) {
	var line []byte
	for {
		part, err := in.ReadSlice('\n')
		line = append(line, part...)
		switch {
		case len(line) > room:
			return nil, errRequest
		case err == nil:
			return line, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			if len(line) != 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

func fieldName(line []byte) string {
	name, _, _ := bytes.Cut(line, []byte(":"))
	return string(bytes.TrimSpace(name))
}

func (r *request) values(name string) []string {
	var out []string
	for _, line := range r.fields {
		if strings.EqualFold(fieldName(line), name) {
			_, value, _ := bytes.Cut(line, []byte(":"))
			out = append(out, string(bytes.TrimSpace(value)))
		}
	}
	return out
}

// place splits the address of a request into its scheme, its server and what
// the server gets to see.
func (r *request) place() (scheme, host, path string) {
	scheme, rest, found := strings.Cut(r.target, "://")
	if !found {
		return "", "", ""
	}
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	host, path = rest[strings.LastIndexByte(rest[:end], '@')+1:end], rest[end:]
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if r.method == "OPTIONS" && end == len(rest) {
		path = "*" // RFC 9112, section 3.2.4.
	}
	return strings.ToLower(scheme), host, path
}

// head is the start of the request for the next one on the way, without what
// was only for this check.
func (r *request) head(target, credentials string) []byte {
	var out bytes.Buffer
	out.WriteString(r.method + " " + target + " " + r.version + "\r\n")
	dropped := false
	for _, line := range r.fields {
		if line[0] != ' ' && line[0] != '\t' { // Otherwise it belongs to the line before.
			name := fieldName(line)
			dropped = strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "Proxy-Connection")
		}
		if !dropped {
			out.Write(line)
		}
	}
	if credentials != "" {
		out.WriteString("Proxy-Authorization: " + credentials + "\r\n")
	}
	out.WriteString("\r\n")
	return out.Bytes()
}

func (r *request) chunked() bool {
	return strings.Contains(strings.ToLower(strings.Join(r.values("Transfer-Encoding"), ",")), "chunked")
}

func (r *request) length() int64 {
	list := r.values("Content-Length")
	if len(list) == 0 {
		return 0
	}
	length, err := strconv.ParseInt(list[0], 10, 64)
	if err != nil || length < 0 {
		return 0
	}
	return length
}

// copyBody passes on what belongs to the request, and not a byte more.
func (r *request) copyBody(to io.Writer, in *bufio.Reader) error {
	if !r.chunked() {
		return copyExactly(to, in, r.length())
	}
	for {
		line, err := readLine(in, longestHead)
		if err != nil {
			return err
		}
		if _, err := to.Write(line); err != nil {
			return err
		}
		digits, _, _ := strings.Cut(strings.TrimSpace(string(line)), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(digits), 16, 64)
		if err != nil || size < 0 {
			return errRequest
		}
		if size == 0 {
			break
		}
		if err := copyExactly(to, in, size); err != nil {
			return err
		}
		if line, err = readLine(in, longestHead); err != nil { // The end of the chunk.
			return err
		}
		if _, err := to.Write(line); err != nil {
			return err
		}
	}
	for { // Fields after the content, and an empty line.
		line, err := readLine(in, longestHead)
		if err != nil {
			return err
		}
		if _, err := to.Write(line); err != nil || len(bytes.TrimRight(line, "\r\n")) == 0 {
			return err
		}
	}
}

// copyExactly sends each part as soon as it is there.
func copyExactly(to io.Writer, in *bufio.Reader, count int64) error {
	buffer := make([]byte, min(count, 32<<10))
	for count > 0 {
		got, err := in.Read(buffer[:min(count, int64(len(buffer)))])
		if got > 0 {
			if _, err := to.Write(buffer[:got]); err != nil {
				return err
			}
			count -= int64(got)
		}
		if err != nil && count > 0 {
			return err
		}
	}
	return nil
}
