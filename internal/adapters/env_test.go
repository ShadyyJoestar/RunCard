package adapters

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ShadyyJoestar/RunCard/internal/model"
)

func TestParseEnvKeyStatusQuotesAndComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	content := "" +
		"EMPTY_PLAIN=\n" +
		"EMPTY_COMMENT= # note\n" +
		"EMPTY_DQUOTE=\"\" # note\n" +
		"EMPTY_SQUOTE='' # note\n" +
		"EMPTY_SPACES=\"   \" # note\n" +
		"PRESENT_Q=\"hello#world\" # note\n" +
		"PRESENT_HASH=abc#123\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write env: %v", err)
	}

	keys, exists, err := parseEnvKeyStatus(path)
	if err != nil || !exists {
		t.Fatalf("parseEnvKeyStatus failed: exists=%v err=%v", exists, err)
	}

	for _, k := range []string{"EMPTY_PLAIN", "EMPTY_COMMENT", "EMPTY_DQUOTE", "EMPTY_SQUOTE", "EMPTY_SPACES"} {
		if keys[k] != model.EnvEmpty {
			t.Errorf("%s = %q, want %q", k, keys[k], model.EnvEmpty)
		}
	}
	for _, k := range []string{"PRESENT_Q", "PRESENT_HASH"} {
		if keys[k] != model.EnvPresent {
			t.Errorf("%s = %q, want %q", k, keys[k], model.EnvPresent)
		}
	}
}

func TestInspectLaravelEnvQuotesAndComments(t *testing.T) {
	dir := t.TempDir()

	emptyPath := filepath.Join(dir, ".env.empty")
	if err := os.WriteFile(emptyPath, []byte("APP_KEY=\"\" # todo\nAPP_DEBUG=\"true\" # dev\n"), 0o644); err != nil {
		t.Fatalf("write env: %v", err)
	}
	hasKey, isEmpty, debugTrue := inspectLaravelEnv(emptyPath)
	if !hasKey || !isEmpty || !debugTrue {
		t.Errorf("got hasKey=%v isEmpty=%v debugTrue=%v, want true/true/true", hasKey, isEmpty, debugTrue)
	}

	setPath := filepath.Join(dir, ".env.set")
	if err := os.WriteFile(setPath, []byte("APP_KEY=base64:abc#def\nAPP_DEBUG=false # prod\n"), 0o644); err != nil {
		t.Fatalf("write env: %v", err)
	}
	hasKey, isEmpty, debugTrue = inspectLaravelEnv(setPath)
	if !hasKey || isEmpty || debugTrue {
		t.Errorf("got hasKey=%v isEmpty=%v debugTrue=%v, want true/false/false", hasKey, isEmpty, debugTrue)
	}
}