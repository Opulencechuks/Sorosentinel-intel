package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// runWordlint runs `go run ./cmd/wordlint` with the given arguments.
// It returns the stdout+stderr output and the exit code.
func runWordlint(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("go", "run", "./cmd/wordlint", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	output := stdout.String() + stderr.String()
	exitCode := 0
	if err != nil {
		exitCode = 1
		if exitErr := err.(*exec.ExitError); exitErr != nil {
			// exec.ExitError on Windows has the exit code in the process state
			if p := exitErr.ProcessState; p != nil {
				if code, ok := p.ExitCode(); ok {
					exitCode = code
				}
			}
		}
	}
	return output, exitCode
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

func TestWordlintBlockedTermFailsWithLineNumber(t *testing.T) {
	// Create a temp directory with a blocklist containing a blocked term,
	// and a template/text that includes that term.
	// This test uses -docs to verify line number output in stderr.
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

	// Also create a markdown doc with the blocked term in it.
	mdDir := filepath.Join(tmpDir, "docs")
	os.MkdirAll(mdDir, 0755)
	mdFile := filepath.Join(mdDir, "sample.md")
	if err := os.WriteFile(mdFile, []byte("Title\nThis scam observed {as_of}.\n"), 0644); err != nil {
		t.Fatal(err)
	}

	out, exit := runWordlint(t, "-dir", tmpDir, "-docs", mdDir)
	if exit == 0 {
		t.Fatalf("wordlint -dir blocked-dir -docs exited 0; expected non-zero; output: %s", out)
	}
	// The output should mention "blocked terms" and include a line number.
	if !contains(out, "blocked terms") {
		t.Fatalf("expected 'blocked terms' in output, got: %s", out)
	}
	// Line number format should include ":1" or similar (line 1 of the markdown file).
	// The format is "sample.md:1: blocked terms: scam"
	if !contains(out, ":1") && !contains(out, ":2") {
		t.Logf("output contains: %s", out) // debug
		t.Fatalf("expected line number in output (e.g. ':1' or ':2'), got: %s", out)
	}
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
