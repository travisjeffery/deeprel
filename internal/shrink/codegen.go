package shrink

import (
	"bytes"
	"fmt"
	"go/format"
	"strconv"
	"strings"
	"unicode"

	"github.com/travisjeffery/deeprel/internal/schema"
)

// TestGenOptions controls generated Go regression test naming and defaults.
type TestGenOptions struct {
	PackageName   string
	TestName      string
	DefaultTarget string
	DefaultMode   string
}

// GenerateGoRegressionTest emits a standalone, gofmt-clean, zero-external-dependency Go
// regression test (*_test.go) that replays the given cassette via `deeprel replay --json`
// and fails if the deterministic verdict is confirmed, inconclusive, or error.
func GenerateGoRegressionTest(c *schema.Cassette, opts TestGenOptions) ([]byte, error) {
	if err := schema.ValidateCassette(c); err != nil {
		return nil, fmt.Errorf("cannot emit regression test from invalid cassette: %w", err)
	}
	rawCassette, err := schema.MarshalCassette(c)
	if err != nil {
		return nil, fmt.Errorf("marshal cassette: %w", err)
	}

	pkgName := sanitizeIdent(opts.PackageName, "deeprel_regression_test")
	defaultTestBase := c.Fixture
	if defaultTestBase == "" {
		defaultTestBase = c.ID
	}
	if defaultTestBase == "" {
		defaultTestBase = "Cassette"
	}
	testName := normalizeTestName(opts.TestName, defaultTestBase)

	defaultTarget := opts.DefaultTarget
	if defaultTarget == "" && c.Target != nil {
		defaultTarget = c.Target.Path
	}
	defaultMode := opts.DefaultMode
	if defaultMode == "" && c.Target != nil {
		defaultMode = c.Target.Mode
	}

	var src bytes.Buffer
	fmt.Fprintf(&src, "package %s\n\n", pkgName)
	src.WriteString(`import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

`)
	fmt.Fprintf(&src, "func %s(t *testing.T) {\n", testName)
	fmt.Fprintf(&src, "\tcassetteJSON := %s\n\n", strconv.Quote(string(rawCassette)))
	fmt.Fprintf(&src, "\tdeeprelBin := os.Getenv(\"DEEPREL_BIN\")\n")
	fmt.Fprintf(&src, "\tif deeprelBin == \"\" {\n\t\tdeeprelBin = \"deeprel\"\n\t}\n")
	fmt.Fprintf(&src, "\ttarget := os.Getenv(\"DEEPREL_TARGET\")\n")
	fmt.Fprintf(&src, "\tif target == \"\" {\n\t\ttarget = %s\n\t}\n", strconv.Quote(defaultTarget))
	fmt.Fprintf(&src, "\tmode := os.Getenv(\"DEEPREL_MODE\")\n")
	fmt.Fprintf(&src, "\tif mode == \"\" {\n\t\tmode = %s\n\t}\n\n", strconv.Quote(defaultMode))

	src.WriteString(`	cassettePath := filepath.Join(t.TempDir(), "cassette.json")
	if err := os.WriteFile(cassettePath, []byte(cassetteJSON), 0o600); err != nil {
		t.Fatalf("write cassette: %v", err)
	}

	args := []string{"replay", "--cassette", cassettePath, "--json"}
	if target != "" {
		args = append(args, "--target", target)
	}
	if mode != "" {
		args = append(args, "--mode", mode)
	}

	cmd := exec.Command(deeprelBin, args...)
	out, runErr := cmd.Output()

	var verdict struct {
		Schema   int    ` + "`json:\"schema\"`" + `
		Kind     string ` + "`json:\"kind\"`" + `
		Status   string ` + "`json:\"status\"`" + `
		ExitCode int    ` + "`json:\"exit_code\"`" + `
		Summary  string ` + "`json:\"summary\"`" + `
	}
	if err := json.Unmarshal(out, &verdict); err != nil {
		t.Fatalf("parse replay verdict JSON: %v (runErr=%v, raw=%q)", err, runErr, string(out))
	}
	if verdict.Schema != 1 || verdict.Kind != "reliability-verdict" {
		t.Fatalf("unexpected verdict envelope: %+v", verdict)
	}
	if verdict.Status == "confirmed" {
		t.Fatalf("reliability regression reproduced (exit %d): %s", verdict.ExitCode, verdict.Summary)
	}
	if verdict.Status != "refuted" || runErr != nil {
		t.Fatalf("expected clean refuted verdict (exit 0), got status=%q exit=%d runErr=%v summary=%s",
			verdict.Status, verdict.ExitCode, runErr, verdict.Summary)
	}
}
`)

	formatted, err := format.Source(src.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format generated regression test: %w", err)
	}
	return formatted, nil
}

func normalizeTestName(raw, fallbackBase string) string {
	if strings.TrimSpace(raw) == "" {
		return "TestDeeprelRegression" + toExportedCamel(fallbackBase)
	}
	cleaned := sanitizeIdent(raw, "TestDeeprelRegression")
	suffix := cleaned
	if strings.HasPrefix(cleaned, "Test") {
		suffix = cleaned[len("Test"):]
		if suffix == "" {
			return "TestDeeprelRegression"
		}
	}
	runes := []rune(suffix)
	if unicode.IsLower(runes[0]) {
		runes[0] = unicode.ToUpper(runes[0])
	}
	return "Test" + string(runes)
}

func sanitizeIdent(raw, fallback string) string {
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			if b.Len() == 0 && unicode.IsDigit(r) {
				b.WriteByte('_')
			}
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func toExportedCamel(raw string) string {
	var parts []string
	var cur strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			parts = append(parts, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	var out strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		runes := []rune(p)
		runes[0] = unicode.ToUpper(runes[0])
		out.WriteString(string(runes))
	}
	if out.Len() == 0 {
		return "Cassette"
	}
	return out.String()
}
