//go:build !windows

package core

import (
	"errors"
	"os/exec"
	"testing"
	"time"
)

// An audit that is stopped leaves no program running, and starts none.
func TestProgramsEndWithTheAudit(t *testing.T) {
	var p Programs
	if err := p.Run(exec.Command("true")); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { ended <- p.Run(exec.Command("sleep", "60")) }()
	}
	for {
		p.mu.Lock()
		n := len(p.running)
		p.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	begun := time.Now()
	p.Stop()
	for i := 0; i < 2; i++ {
		if err := <-ended; err == nil {
			t.Error("a program that was ended says it went well")
		}
	}
	if d := time.Since(begun); d > 2*time.Second {
		t.Errorf("it took %v", d)
	}
	if err := p.Run(exec.Command("true")); !errors.Is(err, ErrStopped) {
		t.Errorf("a program was started after the end: %v", err)
	}
}
