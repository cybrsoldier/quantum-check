// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"maps"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A crew does parts of a check at the same time. The scanner still puts all that
// is found into the report itself, one after another and in the same order as
// without a crew. So the report does not depend on how many helpers there are.
type crew struct {
	helpers []*scanner
	work    chan *sideJob
	all     sync.WaitGroup
	open    sync.WaitGroup // The jobs that are not done.
	quit    atomic.Bool
	took    atomic.Int64 // How much later the choices let the check end, see choiceShare.
}

// A sideJob is a part of a check that a helper can do before its turn. It must
// change nothing but its own result.
type sideJob struct {
	do   func(s *scanner)
	done chan struct{} // Closed when a helper has done it. Nil without a crew.
	good bool          // It was done to its end.

	bytes   int64        // How many were read, without those of the modules.
	modules []moduleRead // The other files that were read for it.
	left    []leftChoice
	looks   int
	took    time.Duration
}

// A moduleRead is a file that was read for another one.
type moduleRead struct {
	name  string
	bytes int64
}

type leftChoice struct {
	file string
	why  choiceGap
}

// newCrew starts the helpers. It gives nil when the check does one thing after
// another.
func (s *scanner) newCrew() *crew {
	jobs := s.options.Jobs
	if jobs <= 0 {
		jobs = runtime.GOMAXPROCS(0)
	}
	if jobs == 1 || s.options.JavaScriptParser != nil && !s.options.JavaScriptAtOnce || s.work != nil || s.root == nil || s.options.Programs || s.only != "" {
		return nil
	}
	c := &crew{work: make(chan *sideJob, jobs)}
	headers, rubies := sync.OnceValue(s.helper(nil, nil).headerPlaces), sync.OnceValue(s.helper(nil, nil).rubyPlaces)
	for range jobs {
		helper := s.helper(headers, rubies)
		c.helpers = append(c.helpers, helper)
		c.all.Go(func() {
			defer helper.folders.close()
			for job := range c.work {
				if !c.quit.Load() {
					helper.help(c, job)
				}
				close(job.done)
				c.open.Done()
			}
		})
	}
	return c
}

// end stops the helpers and waits for them.
func (c *crew) end() {
	if c != nil {
		c.quit.Store(true)
		close(c.work)
		c.all.Wait()
	}
}

// ahead is how many jobs can wait for their turn.
func (c *crew) ahead() int {
	if c == nil {
		return 1
	}
	return 16 * len(c.helpers)
}

// helper is a scanner of its own for the same folder. Nothing that it does
// changes the first one.
func (s *scanner) helper(headers, rubies func() map[string][]string) *scanner {
	h := &scanner{root: s.root, folder: s.folder, options: s.options, ignore: s.ignore, listed: s.listed, today: s.today, siteRoot: s.siteRoot, choiceLimit: s.choiceLimit, run: &engine.Run{}, counted: map[string]int64{}}
	h.ctx = context.WithValue(s.ctx, lastMaskKey{}, &lastMask{})
	h.shared.scan = h
	h.crates = newCrateModules(h.ctx, h.moduleFile, h.rustOwner, h.rustNames)
	h.includes = newCIncludes(h.ctx, h.moduleFile, h.headerNames, headers)
	h.python = newPythonFiles(h.moduleFile, h.pythonNames)
	h.ruby = newRubyFiles(h.moduleFile, rubies)
	return h
}

// allRead gives the helpers what the files say about each other. From here on
// it does not change.
func (c *crew) allRead(s *scanner) {
	if c == nil {
		return
	}
	c.open.Wait() // Also for those that nobody asked for in the end.
	for _, helper := range c.helpers {
		helper.shared, helper.project = s.shared, s.project
		helper.shared.scan, helper.shared.left = helper, nil
		index := *s.shared.project()
		index.imports, index.known, index.setIn = map[pythonImport]int{}, nil, nil
		helper.shared.index = &index
	}
}

// aside lets a helper do a job, if there is one for it. finish must be called
// for each job, in the order in which their results count.
func (s *scanner) aside(do func(s *scanner)) *sideJob {
	job := &sideJob{do: do}
	if s.crew != nil {
		job.done = make(chan struct{})
		s.crew.open.Add(1)
		s.crew.work <- job
	}
	return job
}

// done waits for a job, and adds what it has read and left out. It says no when
// the helper could not do it as the scanner would.
func (s *scanner) done(job *sideJob) bool {
	if job.done == nil {
		return false
	}
	<-job.done
	if !job.good || s.ctx.Err() != nil || s.shared.looks+job.looks > s.shared.mostLooks() {
		return false
	}
	left := s.options.MaxTotalBytes - s.readBytes - job.bytes
	for _, module := range job.modules {
		left -= module.bytes
	}
	if left < max(s.options.MaxFileBytes, moduleFileBytes) {
		return false // Near the limit it matters what was read first.
	}
	s.shared.looks += job.looks
	return true
}

// adds puts what a helper has read and left out to that of the scanner. Each
// file counts once.
func (s *scanner) adds(job *sideJob) {
	for _, module := range job.modules {
		if _, read := s.counted[module.name]; !read {
			s.counted[module.name] = module.bytes
			s.readBytes += module.bytes
		}
	}
	for _, one := range job.left {
		s.shared.leaves(one.file, one.why)
	}
	s.choiceTime += job.took
}

// finishJob gives a job its turn. Without a helper, or when that one could not do
// it, the scanner does it itself.
func (s *scanner) finishJob(job *sideJob) {
	if s.done(job) {
		s.adds(job)
	} else {
		job.do(s)
	}
}

// help does one job. A mistake in a reader leaves the job to the scanner, which
// has the same one and says so in the report.
func (s *scanner) help(c *crew, job *sideJob) {
	defer func() {
		if recover() != nil {
			job.good = false
		}
	}()
	before := time.Duration(c.took.Load())
	s.readBytes, s.modules, s.choiceTime, s.shared.left, s.shared.looks = 0, nil, before, nil, 0
	s.chooses, s.moved, s.cloud = false, nil, nil
	job.do(s)
	job.bytes, job.modules, job.looks = s.readBytes, s.modules, s.shared.looks
	for _, module := range job.modules {
		job.bytes -= module.bytes
	}
	for _, why := range slices.Sorted(maps.Keys(s.shared.left)) {
		for _, file := range slices.Sorted(maps.Keys(s.shared.left[why])) {
			job.left = append(job.left, leftChoice{file, why})
		}
	}
	job.took = (s.choiceTime - before) / time.Duration(len(c.helpers)) // The others work at the same time.
	c.took.Add(int64(job.took))
	job.good = s.ctx.Err() == nil
}
