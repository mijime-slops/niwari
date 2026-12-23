package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (p *Podman) Exec(ctx context.Context, containerName, command string, maxOutput int) (ExecResult, error) {
	if strings.TrimSpace(command) == "" {
		return ExecResult{ExitCode: -1}, fmt.Errorf("command is empty")
	}
	cmd := exec.CommandContext(ctx, p.binary, "exec", containerName, "sh", "-c", command)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	stdout := newLimitedBuffer(maxOutput)
	stderr := newLimitedBuffer(maxOutput)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	result := ExecResult{
		Stdout:          stdout.Bytes(),
		Stderr:          stderr.Bytes(),
		StdoutTruncated: stdout.Truncated(),
		StderrTruncated: stderr.Truncated(),
	}
	if err == nil {
		return result, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
		// A deadline or cancellation kills podman, so report the context
		// error instead of presenting the signal as a command exit status.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		return result, nil
	}
	result.ExitCode = -1
	return result, err
}

// WriteFile streams r into path inside the container. The bytes go to a
// sibling temp file first and are renamed over the target only after the
// stream completes, so a failed upload (client disconnect, size cap) keeps
// the previous file intact. Paths travel as literal argv to tee/mv, so no
// quoting or shell interpretation is involved.
func (p *Podman) WriteFile(ctx context.Context, containerName, path string, r io.Reader) error {
	dir := filepath.Dir(path)
	if _, err := p.run(ctx, 30*time.Second, "exec", containerName, "mkdir", "-p", dir); err != nil {
		return fmt.Errorf("create parent directory: %w", err)
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("generate temp suffix: %w", err)
	}
	part := filepath.Join(dir, filePartPrefix+hex.EncodeToString(suffix))
	cmd := exec.CommandContext(ctx, p.binary, "exec", "-i", containerName, "tee", part)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	// tee also echoes to stdout; leaving cmd.Stdout nil sends it to
	// /dev/null instead of stalling the pipe.
	stderr := newLimitedBuffer(4096)
	cmd.Stderr = stderr
	cmd.Stdin = r
	if err := cmd.Run(); err != nil {
		_, _ = p.run(ctx, 30*time.Second, "exec", containerName, "rm", "-f", part)
		return fmt.Errorf("write file: %w: %s", err, strings.TrimSpace(string(stderr.Bytes())))
	}
	if _, err := p.run(ctx, 30*time.Second, "exec", containerName, "mv", part, path); err != nil {
		_, _ = p.run(ctx, 30*time.Second, "exec", containerName, "rm", "-f", part)
		return fmt.Errorf("publish file: %w", err)
	}
	return nil
}

// ReadFile streams the contents of path out of the container through a
// `podman exec cat` pipe. Close on the returned reader reaps the process
// and reports its failure.
func (p *Podman) ReadFile(ctx context.Context, containerName, path string) (io.ReadCloser, error) {
	cmd := exec.CommandContext(ctx, p.binary, "exec", containerName, "cat", path)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := newLimitedBuffer(4096)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	return &containerPipe{cmd: cmd, stdout: stdout, stderr: stderr}, nil
}

// containerPipe adapts a `podman exec cat` process into an io.ReadCloser.
// Close closes the read end and then waits for the process, surfacing the
// command's own failure (for example a file that vanished mid-stream).
type containerPipe struct {
	cmd    *exec.Cmd
	stdout io.ReadCloser
	stderr *limitedBuffer
}

func (p *containerPipe) Read(b []byte) (int, error) { return p.stdout.Read(b) }

func (p *containerPipe) Close() error {
	err := p.stdout.Close()
	if waitErr := p.cmd.Wait(); err == nil && waitErr != nil {
		err = fmt.Errorf("read file: %w: %s", waitErr, strings.TrimSpace(string(p.stderr.Bytes())))
	}
	return err
}

// FileSize reports the byte size of a regular file. The existence probe
// and the size read run in one shell invocation; the path reaches the
// shell as a literal argument ($1), never as interpolated text. A failed
// probe is reported as ErrFileNotFound rather than a runtime failure: the
// transfer directory belongs to the instance's own user, so an existing
// but unreadable file is not a case the gateway needs to distinguish.
func (p *Podman) FileSize(ctx context.Context, containerName, path string) (int64, error) {
	out, err := p.run(ctx, 30*time.Second, "exec", containerName, "sh", "-c", `[ -f "$1" ] && wc -c < "$1"`, "sh", path)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return 0, ErrFileNotFound
		}
		return 0, fmt.Errorf("stat file: %w", err)
	}
	size, convErr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if convErr != nil {
		return 0, fmt.Errorf("stat file: unexpected wc output %q", strings.TrimSpace(string(out)))
	}
	return size, nil
}

// ListFiles lists the regular files directly inside dir with their sizes
// and modification times. stat -c is the one spelling both coreutils and
// busybox support, with tab-separated fields so names containing spaces
// parse safely. Entries whose names the API could never accept (control
// characters, separators) are skipped instead of surfaced broken. The
// shell glob `*` never matches dot-prefixed names, which keeps WriteFile's
// in-flight parts out of the listing.
func (p *Podman) ListFiles(ctx context.Context, containerName, dir string) ([]FileInfo, error) {
	// The format string contains real tab characters, not \t escapes, so
	// it does not depend on any stat implementation interpreting escapes.
	script := "cd \"$1\" 2>/dev/null || exit 0\n" +
		"for f in *; do\n" +
		"  [ -f \"$f\" ] || continue\n" +
		"  LC_ALL=C stat -c '%s\t%Y\t%n' \"$f\" 2>/dev/null || continue\n" +
		"done\n"
	out, truncated, err := p.runCapped(ctx, 30*time.Second, listFilesMaxOutput, "exec", containerName, "sh", "-c", script, "sh", dir)
	if err != nil {
		return nil, fmt.Errorf("list files: %w", err)
	}
	if truncated {
		return nil, fmt.Errorf("list files: output exceeded %d bytes", listFilesMaxOutput)
	}
	var files []FileInfo
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 {
			continue
		}
		size, sizeErr := strconv.ParseInt(fields[0], 10, 64)
		modTime, modErr := strconv.ParseInt(fields[1], 10, 64)
		if sizeErr != nil || modErr != nil {
			continue
		}
		name := fields[2]
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\t\n\r/") {
			continue
		}
		files = append(files, FileInfo{Name: name, Size: size, ModTime: modTime})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

// RemoveFile deletes path inside the container. A missing file is not an
// error (rm -f semantics); callers that care gate the call on FileSize.
func (p *Podman) RemoveFile(ctx context.Context, containerName, path string) error {
	if _, err := p.run(ctx, 30*time.Second, "exec", containerName, "rm", "-f", "--", path); err != nil {
		return fmt.Errorf("remove file: %w", err)
	}
	return nil
}

// runCapped is run with a stdout cap; exceeding the cap is reported so a
// chatty command cannot be mistaken for complete output.
