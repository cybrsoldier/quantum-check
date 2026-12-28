// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// PortHere is the place in the arguments of a question where the port of the
// address goes.
const PortHere = "{port}"

// A Question is a program with arguments that let it connect to an address of
// this check at 127.0.0.1, and to nothing else.
type Question struct {
	Command     []string
	Environment []string
	Folder      string
	Patience    time.Duration     // For the program to connect, or to end.
	Started     func(kill func()) // Gets what ends the program at once.
}

// An Offer is what a program says it can do.
type Offer struct {
	New     bool // It knows the new key exchange.
	Names   []string
	Finding engine.Observation // Without a place.
}

// An Answer is how a question ended. Without a connection it has no offer.
type Answer struct {
	Offer    *Offer
	ExitCode int
	Late     bool // The program was stopped before it connected.
}

const (
	lastWords = 300 * time.Millisecond // For a connection that is still being read when the program has ended.
	goodbye   = time.Second            // For a program that has connected to end by itself.
)

// Ask starts the program, reads the first message of its first connection, and
// ends it with all that it started.
func Ask(ctx context.Context, question Question) (Answer, error) {
	var seen record
	connected := make(chan struct{}, 1)
	seen.each = func(visit engine.WatchedConnection) {
		if visit.OffersNew == nil { // It ended before it said something.
			return
		}
		select {
		case connected <- struct{}{}:
		default:
		}
	}
	door, err := openDoor(ctx, &seen, Visitors{Patience: question.Patience})
	if err != nil {
		return Answer{}, err
	}
	defer door.close()
	_, port, _ := net.SplitHostPort(door.addresses(false)[0])
	command, stop, ended, err := question.start(port, nil)
	if err != nil {
		return Answer{}, err
	}
	over := time.NewTimer(question.Patience)
	defer over.Stop()
	answer := Answer{}
	select {
	case <-connected:
		select {
		case <-ended:
		case <-time.After(goodbye):
		case <-ctx.Done():
		}
	case <-ended:
		select {
		case <-connected:
		case <-time.After(lastWords):
		}
	case <-over.C:
		answer.Late = true
	case <-ctx.Done():
		answer.Late = true
	}
	stop.end(ended)
	answer.ExitCode = command.ProcessState.ExitCode()
	seen.lock.Lock()
	defer seen.lock.Unlock()
	for _, key := range seen.order {
		if one := seen.entries[key]; one.connection.OffersNew != nil {
			answer.Offer, answer.Late = one.offer(), false
			break
		}
	}
	return answer, nil
}

// ErrLate says that a program did not end in time, and was stopped.
var ErrLate = errors.New("the program did not end in time")

// Read gives what a short command prints, and ends it with all that it started.
func Read(ctx context.Context, question Question) ([]byte, error) {
	var out bytes.Buffer
	command, stop, ended, err := question.start("", &out)
	if err != nil {
		return nil, err
	}
	over := time.NewTimer(question.Patience)
	defer over.Stop()
	select {
	case <-ended:
	case <-over.C:
		err = ErrLate
	case <-ctx.Done():
		err = ErrLate
	}
	stop.end(ended)
	if err == nil && !command.ProcessState.Success() {
		err = errors.New("the program ended with an error")
	}
	return out.Bytes(), err
}

func (q Question) start(port string, out io.Writer) (*exec.Cmd, *stopper, <-chan struct{}, error) {
	var arguments []string
	for _, one := range q.Command[1:] {
		arguments = append(arguments, strings.ReplaceAll(one, PortHere, port))
	}
	command := exec.Command(q.Command[0], arguments...)
	command.Env, command.Dir, command.Stdout, command.WaitDelay = q.Environment, q.Folder, out, goodbye
	apart(command)
	if err := command.Start(); err != nil {
		return nil, nil, nil, ErrStart
	}
	stop, ended := &stopper{process: command.Process, group: true}, make(chan struct{})
	go func() {
		_ = command.Wait()
		close(ended)
	}()
	if q.Started != nil {
		q.Started(func() {
			if !stop.over(ended) {
				stop.kill()
			}
		})
	}
	return command, stop, ended, nil
}

// over says that nothing of the program runs any more.
func (s *stopper) over(ended <-chan struct{}) bool {
	select {
	case <-ended:
		return len(s.left()) == 0
	default:
		return false
	}
}

// end ends the program and what it started, first by asking.
func (s *stopper) end(ended <-chan struct{}) {
	for _, step := range []func(){s.ask, s.kill} {
		if s.over(ended) {
			break
		}
		step()
		if gone(s, ended, goodbye) {
			break
		}
	}
	<-ended
}

func (s *seen) offer() *Offer {
	c := s.connection
	return &Offer{New: *c.OffersNew, Names: c.Offered, Finding: s.finding("")}
}

// SSHOffer says what the key exchanges of an SSH program mean, in its order.
func SSHOffer(names []string) (*Offer, error) {
	if len(names) == 0 {
		return nil, errors.New("no key exchange is named")
	}
	visit := sshVisitor("", "", names)
	return visit.offer(), nil
}
