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

// TestGenOptions controls generated Go or Rust regression test naming and defaults.
type TestGenOptions struct {
	PackageName   string
	TestName      string
	DefaultTarget string
	DefaultMode   string
	Lang          string // "", "auto", "go", "rust", "rust-tokio"
	AsyncTokio    bool   // emit #[tokio::test] async fn when emitting Rust
}

// GenerateRegressionTest dispatches regression test generation to Go or Rust based on opts.Lang
// (defaulting to Rust when outPath ends with ".rs", otherwise Go).
func GenerateRegressionTest(c *schema.Cassette, outPath string, opts TestGenOptions) ([]byte, error) {
	lang := strings.ToLower(strings.TrimSpace(opts.Lang))
	if lang == "" || lang == "auto" {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(outPath)), ".rs") {
			lang = "rust"
		} else {
			lang = "go"
		}
	}
	switch lang {
	case "go":
		return GenerateGoRegressionTest(c, opts)
	case "rust":
		return GenerateRustRegressionTest(c, opts)
	case "rust-tokio", "tokio":
		cp := opts
		cp.AsyncTokio = true
		return GenerateRustRegressionTest(c, cp)
	default:
		return nil, fmt.Errorf("unsupported regression test language %q (expected auto, go, rust, or rust-tokio)", opts.Lang)
	}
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

// GenerateRustRegressionTest emits a standalone, zero-external-crate Rust regression test
// (`#[test]` by default, or `#[tokio::test]` when opts.AsyncTokio is true) that replays
// the given cassette via `deeprel replay --json` and fails if the deterministic verdict
// is confirmed, inconclusive, or error.
func GenerateRustRegressionTest(c *schema.Cassette, opts TestGenOptions) ([]byte, error) {
	if err := schema.ValidateCassette(c); err != nil {
		return nil, fmt.Errorf("cannot emit regression test from invalid cassette: %w", err)
	}
	rawCassette, err := schema.MarshalCassette(c)
	if err != nil {
		return nil, fmt.Errorf("marshal cassette: %w", err)
	}

	defaultTestBase := c.Fixture
	if defaultTestBase == "" {
		defaultTestBase = c.ID
	}
	if defaultTestBase == "" {
		defaultTestBase = "cassette"
	}
	testName := normalizeRustTestName(opts.TestName, defaultTestBase)

	defaultTarget := opts.DefaultTarget
	if defaultTarget == "" && c.Target != nil {
		defaultTarget = c.Target.Path
	}
	defaultMode := opts.DefaultMode
	if defaultMode == "" && c.Target != nil {
		defaultMode = c.Target.Mode
	}

	attr := "#[test]"
	fnHeader := fmt.Sprintf("fn %s() {", testName)
	if opts.AsyncTokio {
		attr = "#[tokio::test]"
		fnHeader = fmt.Sprintf("async fn %s() {", testName)
	}

	var src bytes.Buffer
	src.WriteString(`use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn extract_json_string(raw: &str, key: &str) -> Option<String> {
    let top_prefix = format!("  \"{}\":", key);
    let rest = raw
        .lines()
        .find_map(|line| line.strip_prefix(&top_prefix))
        .or_else(|| {
            let needle = format!("\"{}\":", key);
            raw.find(&needle).map(|idx| &raw[idx + needle.len()..])
        })?
        .trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                        }
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_json_i64(raw: &str, key: &str) -> Option<i64> {
    let top_prefix = format!("  \"{}\":", key);
    let rest = raw
        .lines()
        .find_map(|line| line.strip_prefix(&top_prefix))
        .or_else(|| {
            let needle = format!("\"{}\":", key);
            raw.find(&needle).map(|idx| &raw[idx + needle.len()..])
        })?
        .trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(rest.len());
    rest[..end].parse::<i64>().ok()
}

`)
	fmt.Fprintf(&src, "%s\n%s\n", attr, fnHeader)
	fmt.Fprintf(&src, "    const CASSETTE_JSON: &str = %s;\n\n", rustRawString(string(rawCassette)))
	src.WriteString(`    let deeprel_bin = env::var("DEEPREL_BIN").unwrap_or_else(|_| "deeprel".to_string());
    let target = env::var("DEEPREL_TARGET")
        .ok()
        .filter(|v| !v.is_empty())
`)
	fmt.Fprintf(&src, "        .unwrap_or_else(|| %s.to_string());\n", rustQuotedString(defaultTarget))
	src.WriteString(`    let mode = env::var("DEEPREL_MODE")
        .ok()
        .filter(|v| !v.is_empty())
`)
	fmt.Fprintf(&src, "        .unwrap_or_else(|| %s.to_string());\n\n", rustQuotedString(defaultMode))
	src.WriteString(`    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let cassette_path = env::temp_dir().join(format!(
        "deeprel-cassette-{}-{}-{}.json",
        std::process::id(),
        nanos,
        seq
    ));
    fs::write(&cassette_path, CASSETTE_JSON).expect("write cassette JSON");
    let _guard = TempFileGuard(cassette_path.clone());

    let mut cmd = Command::new(&deeprel_bin);
    cmd.arg("replay")
        .arg("--cassette")
        .arg(&cassette_path)
        .arg("--json");
    if !target.is_empty() {
        cmd.arg("--target").arg(&target);
    }
    if !mode.is_empty() {
        cmd.arg("--mode").arg(&mode);
    }

    let output = cmd.output().expect("execute deeprel replay");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let schema = extract_json_i64(&stdout, "schema")
        .unwrap_or_else(|| panic!("parse replay verdict schema failed (stdout={stdout:?}, stderr={stderr:?})"));
    let kind = extract_json_string(&stdout, "kind")
        .unwrap_or_else(|| panic!("parse replay verdict kind failed (stdout={stdout:?}, stderr={stderr:?})"));
    let status = extract_json_string(&stdout, "status")
        .unwrap_or_else(|| panic!("parse replay verdict status failed (stdout={stdout:?}, stderr={stderr:?})"));
    let exit_code = extract_json_i64(&stdout, "exit_code").unwrap_or(-1);
    let summary = extract_json_string(&stdout, "summary").unwrap_or_default();

    assert_eq!(schema, 1, "unexpected verdict schema (stdout={stdout:?})");
    assert_eq!(
        kind, "reliability-verdict",
        "unexpected verdict kind (stdout={stdout:?})"
    );
    if status == "confirmed" {
        panic!("reliability regression reproduced (exit {exit_code}): {summary}");
    }
    assert!(
        status == "refuted" && output.status.success(),
        "expected clean refuted verdict (exit 0), got status={status:?} exit={exit_code} proc={:?} summary={summary} stderr={stderr}",
        output.status.code()
    );
}
`)
	return src.Bytes(), nil
}

func normalizeRustTestName(raw, fallbackBase string) string {
	base := strings.TrimSpace(raw)
	if base == "" {
		return "deeprel_regression_" + toSnakeCase(fallbackBase)
	}
	snake := toSnakeCase(base)
	if snake == "" {
		return "deeprel_regression_cassette"
	}
	if snake[0] >= '0' && snake[0] <= '9' {
		snake = "test_" + snake
	}
	return snake
}

func toSnakeCase(raw string) string {
	var out strings.Builder
	prevUnderscore := true
	runes := []rune(raw)
	for i, r := range runes {
		switch {
		case unicode.IsUpper(r):
			if i > 0 && !prevUnderscore && (unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1])) {
				out.WriteByte('_')
			}
			out.WriteRune(unicode.ToLower(r))
			prevUnderscore = false
		case unicode.IsLower(r) || unicode.IsDigit(r):
			out.WriteRune(r)
			prevUnderscore = false
		default:
			if !prevUnderscore {
				out.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	res := strings.Trim(out.String(), "_")
	if res == "" {
		return "cassette"
	}
	return res
}

func rustRawString(s string) string {
	hashes := 1
	for {
		delim := `"` + strings.Repeat("#", hashes)
		if !strings.Contains(s, delim) {
			pad := strings.Repeat("#", hashes)
			return "r" + pad + `"` + s + `"` + pad
		}
		hashes++
	}
}

func rustQuotedString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case 0:
			b.WriteString(`\0`)
		default:
			if r >= 0x20 && r <= 0x7e {
				b.WriteByte(byte(r))
			} else {
				fmt.Fprintf(&b, `\u{%x}`, r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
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
