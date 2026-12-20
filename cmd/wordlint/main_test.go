package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// runWordlint runs `go run ./cmd/wordlint` with the given arguments.
// It returns the combined stdout+stderr output and the exit code.
func runWordlint(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("go", "run", "./cmd/wordlint", args...)
	cmd.Stdout = &outputWriter{}
	cmd.Stderr = &outputWriter{}
	cmd.Run()
	// exec.Command doesn't directly give exit code; use a helper.
	// Actually let's just use the output and rely on t.Fatalf.
	// Better approach: use cmd.ProcessState.ExitCode().
	return cmd.Output(), cmd.ProcessState.ExitCode()
}

// outputWriter captures stdout/stderr.
type outputWriter struct {
	buf []byte
}

func (w *outputWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), nil
}

func (w *outputWriter) String() string {
	return string(w.buf)
}

func TestWordlintCleanFileExitsZero(t *testing.T) {
	// Create a temp directory with a clean wording registry.
	// We need blocklist.yaml, attribution/, and templates/.
	tmpDir := t.TempDir()

	// Write a minimal blocklist with no blocked terms.
	blocklist := `# Blocklist (clean)
terms: []`
	if err := os.WriteFile(filepath.Join(tmpDir, "blocklist.yaml"), []byte(blocklist), 0644); err != nil {
		t.Fatal(err)
	}

	// Write a minimal attribution.
	attr := `id: a_v1
status: counsel_approved
text: {method} {as_of}. This is an indicator, not a determination of intent or wrongdoing. {methodology_url} {review_url}
`
	if err := os.WriteFile(filepath.Join(tmpDir, "attribution", "a_v1.yaml"), []byte(attr), 0644); err != nil {
		t.Fatal(err)
	}

	// Write a clean template.
	tmpl := `id: x.y.v1
status: counsel_approved
text: Asset {asset} observed {as_of}.
slots:
  asset: asset_key
attribution: a_v1
`
	if err := os.WriteFile(filepath.Join(tmpDir, "templates", "x.y.v1.yaml"), []byte(tmpl), 0644); err != nil {
		t.Fatal(err)
	}

	out, exit := runWordlint(t, "-dir", tmpDir)
	if exit != 0 {
		t.Fatalf("wordlint -dir clean-dir exited %d; output: %s", exit, out)
	}
	if !contains(out, "wordlint: ok") {
		t.Fatalf("expected 'wordlint: ok' in output, got: %s", out)
	}
}

func TestWordlintBlockedTermFails(t *testing.T) {
	// Create a temp directory with a blocklist containing a blocked term,
	// and a template/text that includes that term.
	tmpDir := t.TempDir()

	// Write a blocklist with "scam" as a blocked term.
	blocklist := `# Blocklist
terms:
  - scam`
	if err := os.WriteFile(filepath.Join(tmpDir, "blocklist.yaml"), []byte(blocklist), 0644); err != nil {
		t.Fatal(err)
	}

	// Write a minimal attribution.
	attr := `id: a_v1
status: counsel_approved
text: {method} {as_of}. This is an indicator, not a determination of intent or wrongdoing. {methodology_url} {review_url}
`
	if err := os.WriteFile(filepath.Join(tmpDir, "attribution", "a_v1.yaml"), []byte(attr), 0644); err != nil {
		t.Fatal(err)
	}

	// Write a template with "scam" in the text.
	tmpl := `id: x.y.v1
status: counsel_approved
text: This scam observed {as_of}.
slots:
  asset: asset_key
attribution: a_v1
`
	if err := os.WriteFile(filepath.Join(tmpDir, "templates", "x.y.v1.yaml"), []byte(tmpl), 0644); err != nil {
		t.Fatal(err)
	}

	out, exit := runWordlint(t, "-dir", tmpDir)
	if exit == 0 {
		t.Fatalf("wordlint -dir blocked-dir exited 0; expected non-zero; output: %s", out)
	}
	// The output should mention "blocked terms: scam" and include a line number.
	if !contains(out, "blocked terms") {
		t.Fatalf("expected 'blocked terms' in output, got: %s", out)
	}
	// Line number format should be like "template x.y.v1:1" or similar.
	// The template ID appears in the "Where" field.
}

func TestWordlintMissingPathFails(t *testing.T) {
	// wordlint with a non-existent -dir should fail.
	out, exit := runWordlint(t, "-dir", "/nonexistent/path/that/does/not/exist")
	if exit == 0 {
		t.Fatalf("wordlint -dir nonexistent exited 0; expected non-zero")
	}
	if !contains(out, "wordlint:") {
		t.Fatalf("expected 'wordlint:' error message, got: %s", out)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && containsStr(s, substr)
}

func containsStr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
