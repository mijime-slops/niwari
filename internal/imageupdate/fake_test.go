package imageupdate

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type fakeCall struct {
	Name string
	Args []string
	Env  []string
}

type fakeContainer struct {
	server   *http.Server
	listener net.Listener
}

type fakeExecutor struct {
	mu sync.Mutex

	images       map[string]string
	extraTags    []string
	dangling     []string
	pulled       map[string]string
	pullFail     string
	buildID      string
	buildOutput  string
	buildFail    int
	buildStderr  string
	rmiFail      map[string]bool
	pruneFail    bool
	pruneStderr  string
	gitOutput    string
	gitStderr    string
	systemctlErr string
	healthStatus int
	rootStatus   int
	dshLogs      string
	logs         map[string]string
	runHandler   func(name string, args []string) http.Handler
	onRun        func(name string, args []string)

	calls      []fakeCall
	containers map[string]*fakeContainer
}

func newFakeExecutor() *fakeExecutor {
	return &fakeExecutor{
		images:       map[string]string{},
		pulled:       map[string]string{},
		rmiFail:      map[string]bool{},
		containers:   map[string]*fakeContainer{},
		logs:         map[string]string{},
		healthStatus: http.StatusOK,
		rootStatus:   http.StatusOK,
		dshLogs:      "dsh web: listening\n",
	}
}

func (f *fakeExecutor) resolveLocked(ref string) (string, bool) {
	if id, ok := f.images[ref]; ok {
		return id, true
	}
	for _, id := range f.images {
		if id == ref {
			return id, true
		}
	}
	return "", false
}

func (f *fakeExecutor) currentImage(ref string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.images[ref]
}

func (f *fakeExecutor) hasImage(ref string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.images[ref]
	return ok
}

func (f *fakeExecutor) commandCalls(args ...string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, call := range f.calls {
		if len(args) == 0 {
			out = append(out, call)
			continue
		}
		if call.Name != args[0] {
			continue
		}
		if len(call.Args) < len(args)-1 {
			continue
		}
		match := true
		for i, want := range args[1:] {
			if call.Args[i] != want {
				match = false
				break
			}
		}
		if match {
			out = append(out, call)
		}
	}
	return out
}

func (f *fakeExecutor) Run(c Command) (CommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{Name: c.Name, Args: append([]string(nil), c.Args...), Env: append([]string(nil), c.Env...)})
	f.mu.Unlock()

	switch c.Name {
	case "git":
		return f.runGit(c)
	case "systemctl":
		return f.runSystemctl(c)
	default:
		return f.runPodman(c)
	}
}

func (f *fakeExecutor) runGit(c Command) (CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(c.Args) >= 2 && c.Args[0] == "ls-remote" {
		if f.gitStderr != "" {
			return CommandResult{Stderr: f.gitStderr, ExitCode: 1}, nil
		}
		return CommandResult{Stdout: f.gitOutput}, nil
	}
	return CommandResult{Stderr: "unexpected git args " + strings.Join(c.Args, " "), ExitCode: 1}, nil
}

func (f *fakeExecutor) runSystemctl(c Command) (CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.systemctlErr != "" {
		return CommandResult{Stderr: f.systemctlErr, ExitCode: 1}, nil
	}
	return CommandResult{}, nil
}

func (f *fakeExecutor) runPodman(c Command) (CommandResult, error) {
	if len(c.Args) == 0 {
		return CommandResult{Stderr: "no args", ExitCode: 1}, nil
	}
	switch c.Args[0] {
	case "image":
		return f.runPodmanImage(c)
	case "pull":
		return f.runPodmanPull(c)
	case "tag":
		return f.runPodmanTag(c)
	case "rmi":
		return f.runPodmanRmi(c)
	case "images":
		return f.runPodmanImages(c)
	case "build":
		return f.runBuild(c)
	case "run":
		return f.runContainer(c)
	case "logs":
		return f.runPodmanLogs(c)
	case "rm":
		return f.runPodmanRM(c)
	case "volume":
		return CommandResult{}, nil
	}
	return unexpectedPodmanResult(c), nil
}

func unexpectedPodmanResult(c Command) CommandResult {
	return CommandResult{Stderr: fmt.Sprintf("unexpected podman args: %v", c.Args), ExitCode: 1}
}

func (f *fakeExecutor) runPodmanImage(c Command) (CommandResult, error) {
	if len(c.Args) >= 2 && c.Args[1] == "inspect" {
		ref := c.Args[len(c.Args)-1]
		f.mu.Lock()
		id, ok := f.images[ref]
		f.mu.Unlock()
		if !ok {
			return CommandResult{Stderr: "Error: no such image " + ref + "\n", ExitCode: 1}, nil
		}
		return CommandResult{Stdout: "sha256:" + id + "\n"}, nil
	}
	if len(c.Args) >= 3 && c.Args[1] == "prune" {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.pruneFail {
			return CommandResult{Stderr: f.pruneStderr, ExitCode: 1}, nil
		}
		f.dangling = nil
		return CommandResult{}, nil
	}
	return unexpectedPodmanResult(c), nil
}

func (f *fakeExecutor) runPodmanPull(c Command) (CommandResult, error) {
	ref := c.Args[len(c.Args)-1]
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pullFail != "" {
		return CommandResult{Stderr: f.pullFail, ExitCode: 1}, nil
	}
	if id, ok := f.pulled[ref]; ok {
		f.images[ref] = id
	}
	return CommandResult{}, nil
}

func (f *fakeExecutor) runPodmanTag(c Command) (CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.resolveLocked(c.Args[1])
	if !ok {
		return CommandResult{Stderr: "tag: image not found\n", ExitCode: 1}, nil
	}
	f.images[c.Args[2]] = id
	return CommandResult{}, nil
}

func (f *fakeExecutor) runPodmanRmi(c Command) (CommandResult, error) {
	ref := c.Args[len(c.Args)-1]
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rmiFail[ref] {
		return CommandResult{Stderr: "image is in use\n", ExitCode: 1}, nil
	}
	if _, ok := f.images[ref]; !ok {
		return CommandResult{Stderr: "no such image\n", ExitCode: 1}, nil
	}
	delete(f.images, ref)
	return CommandResult{}, nil
}

func (f *fakeExecutor) runPodmanImages(c Command) (CommandResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if contains(c.Args, "dangling=true") {
		return CommandResult{Stdout: strings.Join(f.dangling, "\n") + "\n"}, nil
	}
	tags := make([]string, 0, len(f.images)+len(f.extraTags))
	for tag := range f.images {
		tags = append(tags, tag)
	}
	tags = append(tags, f.extraTags...)
	sort.Strings(tags)
	return CommandResult{Stdout: strings.Join(tags, "\n") + "\n"}, nil
}

func (f *fakeExecutor) runPodmanLogs(c Command) (CommandResult, error) {
	name := c.Args[len(c.Args)-1]
	f.mu.Lock()
	defer f.mu.Unlock()
	if text, ok := f.logs[name]; ok {
		return CommandResult{Stdout: text}, nil
	}
	if strings.Contains(name, "-dsh-") {
		return CommandResult{Stdout: f.dshLogs}, nil
	}
	return CommandResult{Stdout: "container log\n"}, nil
}

func (f *fakeExecutor) runPodmanRM(c Command) (CommandResult, error) {
	name := c.Args[len(c.Args)-1]
	f.stopContainer(name)
	return CommandResult{}, nil
}

func (f *fakeExecutor) runBuild(c Command) (CommandResult, error) {
	if c.Stdout != nil && f.buildOutput != "" {
		_, _ = c.Stdout.Write([]byte(f.buildOutput))
	}
	if c.Stderr != nil && f.buildStderr != "" {
		_, _ = c.Stderr.Write([]byte(f.buildStderr))
	}
	if f.buildFail != 0 {
		return CommandResult{ExitCode: f.buildFail}, nil
	}
	candidate := ""
	for i := 0; i+1 < len(c.Args); i++ {
		if c.Args[i] == "-t" {
			candidate = c.Args[i+1]
		}
	}
	if candidate == "" {
		return CommandResult{Stderr: "missing -t\n", ExitCode: 1}, nil
	}
	f.mu.Lock()
	f.images[candidate] = f.buildID
	f.mu.Unlock()
	return CommandResult{}, nil
}

func parseRunContainerArgs(args []string) (name, port string) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			if i+1 < len(args) {
				name = args[i+1]
			}
		case "--publish":
			if i+1 < len(args) {
				parts := strings.Split(args[i+1], ":")
				if len(parts) >= 3 {
					port = parts[len(parts)-2]
				}
			}
		}
	}
	return name, port
}

func openCodePasswordForArgs(args []string) string {
	password := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--env" && strings.HasPrefix(args[i+1], "OPENCODE_PASSWORD=") {
			password = strings.TrimPrefix(args[i+1], "OPENCODE_PASSWORD=")
		}
	}
	return password
}

func (f *fakeExecutor) runContainer(c Command) (CommandResult, error) {
	name, port := parseRunContainerArgs(c.Args)
	if f.onRun != nil {
		f.onRun(name, append([]string(nil), c.Args...))
	}
	handler := f.containerHandler(name, c.Args)
	if f.runHandler != nil {
		if custom := f.runHandler(name, append([]string(nil), c.Args...)); custom != nil {
			handler = custom
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		// Simulate a nonzero command exit rather than a Go-level run error.
		return CommandResult{Stderr: err.Error(), ExitCode: 1}, nil //nolint:nilerr
	}
	server := &http.Server{Handler: handler}
	f.mu.Lock()
	f.containers[name] = &fakeContainer{server: server, listener: listener}
	f.mu.Unlock()
	go func() { _ = server.Serve(listener) }()
	return CommandResult{}, nil
}

func (f *fakeExecutor) containerHandler(name string, args []string) http.Handler {
	password := openCodePasswordForArgs(args)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(name, "-otari-"):
			f.serveOtariHandler(w, r)
		case strings.Contains(name, "-opencode-"):
			serveOpenCodeHandler(w, r, password)
		case strings.Contains(name, "-dsh-"):
			serveDshHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func (f *fakeExecutor) serveOtariHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/health" {
		f.mu.Lock()
		status := f.healthStatus
		f.mu.Unlock()
		w.WriteHeader(status)
		return
	}
	f.mu.Lock()
	status := f.rootStatus
	f.mu.Unlock()
	w.WriteHeader(status)
}

func serveOpenCodeHandler(w http.ResponseWriter, r *http.Request, password string) {
	user, pass, ok := r.BasicAuth()
	if !ok || user != "opencode" || pass != password {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/info" {
		w.WriteHeader(http.StatusOK)
		return
	}
	http.NotFound(w, r)
}

func serveDshHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead && r.URL.Path == "/manifest.webmanifest" {
		w.WriteHeader(http.StatusOK)
		return
	}
	http.NotFound(w, r)
}

func (f *fakeExecutor) stopContainer(name string) {
	f.mu.Lock()
	container := f.containers[name]
	delete(f.containers, name)
	f.mu.Unlock()
	if container != nil {
		_ = container.server.Close()
		_ = container.listener.Close()
	}
}

func fixedNow() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}
