package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The acceptance document maps each item of the MVP acceptance brief to the
// tests that prove it. This check runs with the unit tests, so a guarantee
// can't quietly lose its test.
func TestAcceptanceDocument_NamesOnlyTestsThatExist(t *testing.T) {
	doc, err := os.ReadFile("../docs/acceptance.md")
	if err != nil {
		t.Fatal(err)
	}
	named := regexp.MustCompile(`\bTestAcceptance_\w+`).FindAllString(string(doc), -1)
	if len(named) == 0 {
		t.Fatal("docs/acceptance.md names no tests")
	}

	list := exec.Command("go", "test", "-tags", "e2e", "-list", "^TestAcceptance_", "./...")
	list.Dir = ".."
	var stderr bytes.Buffer
	list.Stderr = &stderr
	out, err := list.Output()
	if err != nil {
		t.Fatalf("go test -list: %v\n%s", err, stderr.String())
	}
	exists := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		exists[strings.TrimSpace(line)] = true
	}

	for _, name := range named {
		if !exists[name] {
			t.Errorf("docs/acceptance.md names %s, but there's no such test", name)
		}
	}
}
