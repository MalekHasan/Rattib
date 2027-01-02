package core

import (
	"errors"
	"os/exec"
	"sync"
	"time"
)

// ErrStopped is the answer to starting a program after Stop.
var ErrStopped = errors.New("the audit was stopped")

// Programs runs other programs and can end them all, so that an audit that is
// told to stop leaves nothing running behind it.
type Programs struct {
	mu      sync.Mutex
	running map[*exec.Cmd]bool
	stopped bool
}

// Started are the programs of this audit.
var Started Programs

// Run is cmd.Run for a program that ends with the audit.
func (p *Programs) Run(cmd *exec.Cmd) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return ErrStopped
	}
	err := cmd.Start()
	if err == nil {
		if p.running == nil {
			p.running = map[*exec.Cmd]bool{}
		}
		p.running[cmd] = true
	}
	p.mu.Unlock()
	if err != nil {
		return err
	}
	err = cmd.Wait()
	p.mu.Lock()
	delete(p.running, cmd)
	p.mu.Unlock()
	return err
}

// Stop ends the programs that run, lets no new one start, and waits a moment
// until they are gone.
func (p *Programs) Stop() {
	p.mu.Lock()
	p.stopped = true
	for cmd := range p.running {
		_ = cmd.Process.Kill()
	}
	p.mu.Unlock()
	for i := 0; i < 100; i++ {
		p.mu.Lock()
		n := len(p.running)
		p.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}
