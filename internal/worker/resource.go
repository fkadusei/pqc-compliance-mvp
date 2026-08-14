package worker

import (
	"errors"
	"time"
)

const (
	hardMaxWorkspaceFiles     = 200_000
	hardMaxWorkspaceFileBytes = int64(100 << 20)
	hardMaxWorkspaceBytes     = int64(1 << 30)
	hardMaxOutboxEntries      = 1000
	hardMaxOutboxFileBytes    = int64(16 << 20)
	hardMaxOutboxBytes        = int64(16 << 30)
)

var (
	ErrJobRuntimeExceeded = errors.New("worker: job runtime limit exceeded")
	ErrWorkspaceLimit     = errors.New("worker: workspace resource limit exceeded")
	ErrOutboxLimit        = errors.New("worker: outbox resource limit exceeded")
)

// ResourcePolicy is operator-owned, never job- or tenant-authored. Hard
// ceilings prevent configuration mistakes from exceeding reviewed bounds.
type ResourcePolicy struct {
	MaxJobRuntime      time.Duration
	MaxWorkspaceFiles  int
	MaxWorkspaceFile   int64
	MaxWorkspaceBytes  int64
	MaxOutboxEntries   int
	MaxOutboxFileBytes int64
	MaxOutboxBytes     int64
}

func DefaultResourcePolicy() ResourcePolicy {
	return ResourcePolicy{
		MaxJobRuntime:      30 * time.Minute,
		MaxWorkspaceFiles:  hardMaxWorkspaceFiles,
		MaxWorkspaceFile:   hardMaxWorkspaceFileBytes,
		MaxWorkspaceBytes:  hardMaxWorkspaceBytes,
		MaxOutboxEntries:   100,
		MaxOutboxFileBytes: hardMaxOutboxFileBytes,
		MaxOutboxBytes:     1 << 30,
	}
}

func (policy ResourcePolicy) validate() error {
	if policy.MaxJobRuntime < 100*time.Millisecond || policy.MaxJobRuntime > 24*time.Hour {
		return errors.New("worker resources: maximum job runtime must be between 100 milliseconds and 24 hours")
	}
	if policy.MaxWorkspaceFiles < 1 || policy.MaxWorkspaceFiles > hardMaxWorkspaceFiles ||
		policy.MaxWorkspaceFile < 1 || policy.MaxWorkspaceFile > hardMaxWorkspaceFileBytes ||
		policy.MaxWorkspaceBytes < policy.MaxWorkspaceFile || policy.MaxWorkspaceBytes > hardMaxWorkspaceBytes {
		return errors.New("worker resources: invalid workspace file, per-file, or total-byte limit")
	}
	if policy.MaxOutboxEntries < 1 || policy.MaxOutboxEntries > hardMaxOutboxEntries ||
		policy.MaxOutboxFileBytes < 1024 || policy.MaxOutboxFileBytes > hardMaxOutboxFileBytes ||
		policy.MaxOutboxBytes < policy.MaxOutboxFileBytes || policy.MaxOutboxBytes > hardMaxOutboxBytes {
		return errors.New("worker resources: invalid outbox entry, per-file, or total-byte limit")
	}
	return nil
}

func ValidateResourcePolicy(policy ResourcePolicy) error { return policy.validate() }
