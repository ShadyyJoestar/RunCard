package adapters

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/model"
)

const DefaultCommandTimeout = 5 * time.Second

type Result struct {
	Runtimes   map[string]model.RuntimeInfo
	Extensions map[string][]string
	EnvKeys    map[string]model.EnvKeyStatus
	Findings   []model.Finding
}

func NewResult() Result {
	return Result{
		Runtimes:   make(map[string]model.RuntimeInfo),
		Extensions: make(map[string][]string),
		EnvKeys:    make(map[string]model.EnvKeyStatus),
		Findings:   make([]model.Finding, 0),
	}
}

type Adapter interface {
	ID() model.Ecosystem
	Detect(rootDir string) (bool, error)
	Inspect(ctx context.Context, rootDir string, cfg config.Config) (Result, error)
}

func Registry() []Adapter {
	return []Adapter{
		NewCommonAdapter(),
		NewGoAdapter(),
		NewNodeAdapter(),
		NewPythonAdapter(),
		NewPHPAdapter(),
		NewGoAdapter(),
	}
}

func RunCommand(
	ctx context.Context,
	dir string,
	timeout time.Duration,
	name string,
	args ...string,
) (string, string, error) {
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
		return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), cmdCtx.Err()
	}
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), err
}