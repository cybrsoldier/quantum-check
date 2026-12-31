// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/cybrsoldier/quantum-check/engine"
)

// JavaScriptWorkerCommand is the same-binary entry point used by the CLI only.
const JavaScriptWorkerCommand = "__quantum-check-js-worker"

const jsWorkerGap = "JavaScript parser result was unavailable"

type jsWorkerReply struct {
	Findings []jsWorkerFinding `json:"findings"`
	Overflow bool              `json:"overflow"`
	Gap      string            `json:"gap,omitempty"`
}

// This transport contains only normalized rule observations. The parent
// assigns source locators, IDs and timestamps after validating the result.
type jsWorkerFinding struct {
	Algorithm string `json:"algorithm,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	Bits      int    `json:"bits,omitempty"`
	Purpose   string `json:"purpose"`
	Result    string `json:"result"`
	Reason    string `json:"reason"`
	Line      int    `json:"line"`
}

// JavaScriptWorker is a supervised parser for one file at a time. Parse uses
// the scan context, and Close ends the session and reaps the process.
type JavaScriptWorker struct {
	ctx            context.Context
	executable     string
	maxSourceBytes int64
	maxFindings    int
	processMu      sync.Mutex
	process        *os.Process
	command        *exec.Cmd
	input          io.WriteCloser
	output         io.ReadCloser
	closed         bool
}

func NewJavaScriptWorker(ctx context.Context, executable string, maxSourceBytes int64, maxFindings int) *JavaScriptWorker {
	return &JavaScriptWorker{ctx: ctx, executable: executable, maxSourceBytes: maxSourceBytes, maxFindings: maxFindings}
}

func (w *JavaScriptWorker) Parse(ctx context.Context, source []byte, limit int) ([]engine.Observation, bool, string) {
	if ctx.Err() != nil || w.ctx.Err() != nil {
		return w.fail(ctx)
	}
	maxReply, ok := jsReplyBudget(len(source), limit)
	if w.closed || !ok || int64(len(source)) > w.maxSourceBytes || limit > w.maxFindings {
		return nil, false, jsWorkerGap
	}
	if w.command == nil {
		if err := w.start(); err != nil {
			return w.fail(ctx)
		}
	}
	process := w.command.Process
	stop := context.AfterFunc(ctx, func() { _ = process.Kill() })
	defer stop()
	if err := writeJavaScriptRequest(w.input, source, limit); err != nil {
		return w.fail(ctx)
	}
	reply, err := readJavaScriptReply(w.output, maxReply)
	if err != nil {
		return w.fail(ctx)
	}
	items, overflow, reason := decodeJavaScriptWorker(reply, limit, len(source))
	if !stop() || ctx.Err() != nil || w.ctx.Err() != nil || reason == jsWorkerGap {
		return w.fail(ctx)
	}
	return items, overflow, reason
}

func (w *JavaScriptWorker) start() error {
	if !filepath.IsAbs(w.executable) {
		return errors.New("invalid JavaScript parser executable")
	}
	command := exec.CommandContext(w.ctx, w.executable, JavaScriptWorkerCommand,
		strconv.FormatInt(w.maxSourceBytes, 10), strconv.Itoa(w.maxFindings))
	command.Dir = filepath.VolumeName(w.executable) + string(os.PathSeparator)
	command.Env = []string{}
	input, err := command.StdinPipe()
	if err != nil {
		return err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		_ = input.Close()
		return err
	}
	w.processMu.Lock()
	defer w.processMu.Unlock()
	if err := command.Start(); err != nil {
		_ = input.Close()
		_ = output.Close()
		return err
	}
	w.command, w.input, w.output = command, input, output
	w.process = command.Process
	return nil
}

func (w *JavaScriptWorker) fail(ctx context.Context) ([]engine.Observation, bool, string) {
	if w.ctx.Err() != nil {
		w.Close()
	} else {
		w.reset()
	}
	if ctx.Err() != nil || w.ctx.Err() != nil {
		return nil, false, jsDeadlineGap
	}
	return nil, false, jsWorkerGap
}

func (w *JavaScriptWorker) Close() {
	if w.closed {
		return
	}
	w.closed = true
	w.reset()
}

// KillActiveProcess can be called during parsing when the caller must exit
// immediately. Ordinary cancellation and Close also reap the process.
func (w *JavaScriptWorker) KillActiveProcess() {
	w.processMu.Lock()
	defer w.processMu.Unlock()
	if w.process != nil {
		_ = w.process.Kill()
	}
}

func (w *JavaScriptWorker) reset() {
	if w.command != nil {
		w.KillActiveProcess()
		_ = w.command.Wait()
		w.command, w.input, w.output = nil, nil, nil
		w.processMu.Lock()
		w.process = nil
		w.processMu.Unlock()
	}
}

func jsReplyBudget(sourceBytes, limit int) (int, bool) {
	// Each finding consumes source bytes. These allowances cover the fixed
	// wire envelope and its normalized records.
	const headerBytes, recordBytes = 256, 512
	maxRecords := min(limit, sourceBytes)
	if maxRecords < 0 || maxRecords > (math.MaxInt-headerBytes)/recordBytes {
		return 0, false
	}
	return headerBytes + maxRecords*recordBytes, true
}

func writeJavaScriptRequest(output io.Writer, source []byte, limit int) error {
	var frame [16]byte
	binary.BigEndian.PutUint64(frame[:8], uint64(len(source)))
	binary.BigEndian.PutUint64(frame[8:], uint64(limit))
	if err := writeJavaScriptBytes(output, frame[:]); err != nil {
		return err
	}
	return writeJavaScriptBytes(output, source)
}

func writeJavaScriptBytes(output io.Writer, data []byte) error {
	written, err := output.Write(data)
	if err == nil && written != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func readJavaScriptReply(input io.Reader, budget int) ([]byte, error) {
	var frame [8]byte
	if _, err := io.ReadFull(input, frame[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint64(frame[:])
	if size == 0 || size > uint64(budget) {
		return nil, errors.New("JavaScript parser response exceeds the wire budget")
	}
	data := make([]byte, int(size))
	_, err := io.ReadFull(input, data)
	return data, err
}

type jsWorkerBuffer struct {
	data    bytes.Buffer
	maximum int
}

func (b *jsWorkerBuffer) Write(data []byte) (int, error) {
	if len(data) > b.maximum-b.data.Len() {
		return 0, errors.New("JavaScript parser response exceeds the wire budget")
	}
	return b.data.Write(data)
}

// ServeJavaScriptWorker processes sized stdin frames until the session ends.
// It does not open source paths, execute JavaScript or use network services.
func ServeJavaScriptWorker(args []string, input io.Reader, output io.Writer) error {
	if len(args) != 2 {
		return errors.New("invalid JavaScript parser request")
	}
	maxSourceBytes, errSize := strconv.ParseInt(args[0], 10, 64)
	maxFindings, errLimit := strconv.Atoi(args[1])
	if errSize != nil || errLimit != nil || maxSourceBytes < 0 || maxFindings < 0 {
		return errors.New("invalid JavaScript parser bounds")
	}
	var frame [16]byte
	for {
		_, err := io.ReadFull(input, frame[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		size, limit := binary.BigEndian.Uint64(frame[:8]), binary.BigEndian.Uint64(frame[8:])
		if size > uint64(maxSourceBytes) || size > uint64(math.MaxInt) || limit > uint64(maxFindings) {
			return errors.New("invalid JavaScript parser request bounds")
		}
		if err := sendJavaScriptReply(input, output, int(size), int(limit)); err != nil {
			return err
		}
	}
}

func sendJavaScriptReply(input io.Reader, output io.Writer, size, limit int) error {
	budget, ok := jsReplyBudget(size, limit)
	if !ok {
		return errors.New("invalid JavaScript parser reply bounds")
	}
	source := make([]byte, size)
	defer clear(source)
	if _, err := io.ReadFull(input, source); err != nil {
		return errors.New("invalid JavaScript parser input")
	}
	items, overflow, gap := scanJavaScript(source, limit)
	reply := jsWorkerReply{Overflow: overflow, Gap: gap, Findings: make([]jsWorkerFinding, 0, len(items))}
	for _, item := range items {
		reply.Findings = append(reply.Findings, jsWorkerFinding{
			Algorithm: item.Algorithm, Parameter: item.Parameter, Bits: item.Bits, Purpose: item.Purpose,
			Result: item.Result, Reason: item.Reason, Line: item.Line,
		})
	}
	buffer := jsWorkerBuffer{maximum: budget}
	if err := json.NewEncoder(&buffer).Encode(reply); err != nil {
		return err
	}
	var frame [8]byte
	binary.BigEndian.PutUint64(frame[:], uint64(buffer.data.Len()))
	if err := writeJavaScriptBytes(output, frame[:]); err != nil {
		return err
	}
	return writeJavaScriptBytes(output, buffer.data.Bytes())
}

func decodeJavaScriptWorker(data []byte, limit, sourceBytes int) ([]engine.Observation, bool, string) {
	var reply jsWorkerReply
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Findings == nil ||
		len(reply.Findings) > min(limit, sourceBytes) || (reply.Overflow && len(reply.Findings) != limit) {
		return nil, false, jsWorkerGap
	}
	switch reply.Gap {
	case "", jsSyntaxGap:
	case jsEncodingGap:
		if len(reply.Findings) != 0 || reply.Overflow {
			return nil, false, jsWorkerGap
		}
	default:
		return nil, false, jsWorkerGap
	}
	items := make([]engine.Observation, 0, len(reply.Findings))
	for _, record := range reply.Findings {
		item, ok := record.observation(reply.Gap == jsSyntaxGap, sourceBytes)
		if !ok {
			return nil, false, jsWorkerGap
		}
		items = append(items, item)
	}
	return items, reply.Overflow, reply.Gap
}

func (f jsWorkerFinding) observation(lexical bool, sourceBytes int) (engine.Observation, bool) {
	var zero engine.Observation
	if f.Line < 0 || f.Line-1 > sourceBytes || f.Bits < 0 ||
		(f.Algorithm != "" && algorithmName(f.Algorithm) != f.Algorithm) {
		return zero, false
	}
	if lexical {
		cue := sourceName("javascript", f.Algorithm, "", f.Line)
		return cue, f.Algorithm != "" && f.Line > 0 && f.Reason == cue.Reason && f.Result == cue.Result &&
			f.Purpose == cue.Purpose && f.Parameter == "" && f.Bits == 0
	}
	switch f.Purpose {
	case "unknown", "mac", "signature", "key_generation", "key_establishment":
	default:
		return zero, false
	}
	switch curve, _ := namedCurve(strings.ToLower(f.Parameter)); f.Parameter {
	case "", curve, "rsa-pss", "ed25519", "ed448", "x25519", "x448":
	default:
		if rule, known := postQuantumMethod(f.Algorithm + "-" + f.Parameter); !known || rule.algorithm != f.Algorithm || rule.parameter != f.Parameter {
			return zero, false
		}
	}
	switch f.Reason {
	case jsArgumentMissing, jsArgumentComputed, jsKeyGeneration, jsECDH, jsRSASignature, jsHashUncertain, jsLegacyHash,
		classicalAgreement, classicalWithNew, newMethodNamed, hybridNamed, statefulNamed, draftNamed, furtherCall:
	default:
		return zero, false
	}
	if f.Result != engine.AtRisk && f.Result != engine.Unknown {
		return zero, false
	}
	return engine.Observation{Source: "javascript", Kind: "INFERRED", Confidence: "INFERRED", Algorithm: f.Algorithm,
		Parameter: f.Parameter, Bits: f.Bits, Purpose: f.Purpose, Result: f.Result, Reason: f.Reason, Line: f.Line}, true
}
