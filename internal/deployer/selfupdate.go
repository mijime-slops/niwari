package deployer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
)

// ExecFunc replaces the current process image. It matches syscall.Exec and
// only returns on failure.
type ExecFunc func(argv0 string, argv []string, envv []string) error

// SelfUpdater compares the executable on disk with the contents that started
// the process and re-execs it when they differ.
type SelfUpdater struct {
	mu       sync.Mutex
	path     string
	baseline [sha256.Size]byte
	exec     ExecFunc
	logger   *slog.Logger
}

// NewSelfUpdater records the SHA-256 of path's current contents.
func NewSelfUpdater(path string, logger *slog.Logger) (*SelfUpdater, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	sum, err := hashExecutable(path)
	if err != nil {
		return nil, err
	}
	return &SelfUpdater{
		path:     path,
		baseline: sum,
		exec:     syscall.Exec,
		logger:   logger,
	}, nil
}

func (u *SelfUpdater) Path() string { return u.path }

func hashExecutable(path string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, fmt.Errorf("open executable %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, fmt.Errorf("hash executable %s: %w", path, err)
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// Update compares the executable on disk with the hash recorded at startup.
// When it changed, Update calls exec to replace the current process in place.
// changed reports whether an exec was attempted. A non-nil error means the old
// process is still running; exec failures keep the previous baseline so a
// later idle transition can retry.
func (u *SelfUpdater) Update(argv, envv []string) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	sum, err := hashExecutable(u.path)
	if err != nil {
		return false, err
	}
	if sum == u.baseline {
		return false, nil
	}
	u.logger.Info("self-update: executable changed, replacing process", "path", u.path)
	if err := u.exec(u.path, argv, envv); err != nil {
		return true, fmt.Errorf("self-update exec %s: %w", u.path, err)
	}
	u.baseline = sum
	return true, nil
}

// RunSelfUpdateLoop waits for engine idle notifications and attempts a
// self-update only while no jobs are active. It returns when ctx is canceled.
func RunSelfUpdateLoop(ctx context.Context, engine *Engine, updater *SelfUpdater, argv, envv []string, logger *slog.Logger) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-engine.IdleNotify():
			if ctx.Err() != nil {
				return
			}
			engine.WithIdle(func() {
				if ctx.Err() != nil {
					return
				}
				changed, err := updater.Update(argv, envv)
				if err == nil {
					return
				}
				if changed {
					logger.Error("self-update exec failed; continuing with current process", "path", updater.Path(), "error", err)
					return
				}
				logger.Warn("self-update check failed", "path", updater.Path(), "error", err)
			})
		}
	}
}
