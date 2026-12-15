package target

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/travisjeffery/deeprel/internal/schema"
)

type cargoCrateInfo struct {
	relDir      string
	packageName string
	binNames    []string
	hasTests    bool
	isWorkspace bool
}

type cargoDetection struct {
	hasCargo        bool
	isWorkspace     bool
	rootPackageName string
	crates          []cargoCrateInfo
	primaryBin      string
	primaryBinPkg   string
	primaryTestPk   string
	hasTests        bool
}

func isRustTargetDir(dirPath, rootDir string, hasCargoRoot bool) bool {
	parent := filepath.Dir(dirPath)
	if hasCargoRoot && parent == rootDir {
		return true
	}
	if _, err := os.Stat(filepath.Join(parent, "Cargo.toml")); err == nil {
		return true
	}
	for _, marker := range []string{"CACHEDIR.TAG", ".rustc_info.json", ".cargo-lock"} {
		if _, err := os.Stat(filepath.Join(dirPath, marker)); err == nil {
			return true
		}
	}
	for _, profile := range []string{"debug", "release"} {
		profDir := filepath.Join(dirPath, profile)
		if fi, err := os.Stat(profDir); err == nil && fi.IsDir() {
			for _, sub := range []string{".cargo-lock", ".fingerprint", "deps", "build", "incremental"} {
				if _, err := os.Stat(filepath.Join(profDir, sub)); err == nil {
					return true
				}
			}
		}
	}
	return false
}

func detectCargoRepo(repoDir string) cargoDetection {
	var det cargoDetection
	rootManifest := filepath.Join(repoDir, "Cargo.toml")
	if _, err := os.Stat(rootManifest); err != nil {
		return det
	}
	det.hasCargo = true

	var crateDirs []string
	seen := make(map[string]struct{})
	addCrateDir := func(dir string) {
		rel, err := filepath.Rel(repoDir, dir)
		if err != nil {
			return
		}
		rel = filepath.ToSlash(rel)
		if _, dup := seen[rel]; dup {
			return
		}
		seen[rel] = struct{}{}
		crateDirs = append(crateDirs, rel)
	}

	addCrateDir(repoDir)
	_ = filepath.WalkDir(repoDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if p != repoDir && (name == ".git" || name == "vendor" || name == "node_modules" ||
				name == "dist" || name == "build" || name == ".deeprel" || strings.HasPrefix(name, ".") ||
				(name == "target" && isRustTargetDir(p, repoDir, true))) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "Cargo.toml" {
			addCrateDir(filepath.Dir(p))
		}
		return nil
	})

	sort.Slice(crateDirs, func(i, j int) bool {
		if crateDirs[i] == "." {
			return true
		}
		if crateDirs[j] == "." {
			return false
		}
		return crateDirs[i] < crateDirs[j]
	})

	for _, relDir := range crateDirs {
		absDir := repoDir
		if relDir != "." {
			absDir = filepath.Join(repoDir, filepath.FromSlash(relDir))
		}
		info, ok := inspectCargoCrate(absDir, relDir)
		if !ok {
			continue
		}
		if relDir == "." {
			if info.isWorkspace {
				det.isWorkspace = true
			}
			if info.packageName != "" {
				det.rootPackageName = info.packageName
			}
		}
		if info.packageName != "" {
			det.crates = append(det.crates, info)
			if info.hasTests {
				det.hasTests = true
			}
		}
	}

	repoBase := strings.ToLower(filepath.Base(repoDir))
	// Choose primary binary deterministically: root crate first, then bin matching repo name, then lexicographical.
	type binCand struct {
		binName string
		pkgName string
		score   int
	}
	var bins []binCand
	for _, c := range det.crates {
		for _, b := range c.binNames {
			sc := 2
			if c.relDir == "." {
				sc = 0
			} else if strings.ToLower(b) == repoBase || strings.ToLower(c.packageName) == repoBase {
				sc = 1
			}
			bins = append(bins, binCand{binName: b, pkgName: c.packageName, score: sc})
		}
	}
	sort.Slice(bins, func(i, j int) bool {
		if bins[i].score != bins[j].score {
			return bins[i].score < bins[j].score
		}
		if bins[i].binName != bins[j].binName {
			return bins[i].binName < bins[j].binName
		}
		return bins[i].pkgName < bins[j].pkgName
	})
	if len(bins) > 0 {
		det.primaryBin = bins[0].binName
		det.primaryBinPkg = bins[0].pkgName
	}

	for _, c := range det.crates {
		if c.hasTests {
			det.primaryTestPk = c.packageName
			break
		}
	}
	if det.primaryTestPk == "" && len(det.crates) > 0 {
		det.primaryTestPk = det.crates[0].packageName
	}

	return det
}

func findCargoCrate(det cargoDetection, rawPkg string) *cargoCrateInfo {
	reqPkg := strings.TrimSpace(rawPkg)
	if reqPkg == "" {
		return nil
	}
	normReq := normalizeCleanRelPkg(reqPkg)
	for i := range det.crates {
		cr := &det.crates[i]
		if cr.packageName == reqPkg || cr.relDir == normReq {
			return cr
		}
	}
	return nil
}

func selectCargoBinCrate(det cargoDetection, rawPkg string) (pkgName, binName string, err error) {
	reqPkg := strings.TrimSpace(rawPkg)
	if reqPkg == "" {
		return det.primaryBinPkg, det.primaryBin, nil
	}
	cr := findCargoCrate(det, reqPkg)
	if cr == nil {
		return "", "", fmt.Errorf("cargo package %q not found in repository", reqPkg)
	}
	if len(cr.binNames) == 0 {
		return "", "", fmt.Errorf("cargo package %q has no binary target (use --kind rust-test or select a binary crate)", cr.packageName)
	}
	return cr.packageName, cr.binNames[0], nil
}

func inspectCargoCrate(absDir, relDir string) (cargoCrateInfo, bool) {
	raw, err := schema.ReadFileBounded(filepath.Join(absDir, "Cargo.toml"), maxDetectFileBytes)
	if err != nil {
		return cargoCrateInfo{}, false
	}
	info := cargoCrateInfo{relDir: relDir}
	var (
		section  string
		autobins = true
		binSet   = make(map[string]struct{})
	)
	addBin := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, dup := binSet[name]; !dup {
			binSet[name] = struct{}{}
			info.binNames = append(info.binNames, name)
		}
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := stripTOMLInlineComment(sc.Text())
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]") {
			section = strings.TrimSpace(trimmed[2 : len(trimmed)-2])
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if section == "workspace" {
				info.isWorkspace = true
			}
			continue
		}
		k, v, ok := parseTOMLKeyVal(trimmed)
		if !ok {
			continue
		}
		switch section {
		case "package":
			if k == "name" && info.packageName == "" {
				info.packageName = v
			} else if k == "autobins" && v == "false" {
				autobins = false
			}
		case "bin":
			if k == "name" {
				addBin(v)
			}
		}
	}

	if info.packageName == "" {
		return info, info.isWorkspace
	}

	if autobins {
		if fi, err := os.Stat(filepath.Join(absDir, "src", "main.rs")); err == nil && !fi.IsDir() {
			addBin(info.packageName)
		}
		if entries, err := os.ReadDir(filepath.Join(absDir, "src", "bin")); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					if fi, err := os.Stat(filepath.Join(absDir, "src", "bin", e.Name(), "main.rs")); err == nil && !fi.IsDir() {
						addBin(e.Name())
					}
				} else if strings.HasSuffix(e.Name(), ".rs") {
					addBin(strings.TrimSuffix(e.Name(), ".rs"))
				}
			}
		}
	}
	sort.Strings(info.binNames)

	// Detect integration tests under tests/ or unit tests inside src/.
	if entries, err := os.ReadDir(filepath.Join(absDir, "tests")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".rs") {
				info.hasTests = true
				break
			}
		}
	}
	if !info.hasTests {
		srcDir := filepath.Join(absDir, "src")
		_ = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".rs") {
				return nil
			}
			b, rErr := schema.ReadFileBounded(p, maxDetectFileBytes)
			if rErr != nil {
				return nil
			}
			s := string(b)
			if strings.Contains(s, "#[test]") || strings.Contains(s, "#[tokio::test") || strings.Contains(s, "#[cfg(test)]") {
				info.hasTests = true
				return fs.SkipAll
			}
			return nil
		})
	}
	return info, true
}

func stripTOMLInlineComment(line string) string {
	inDouble := false
	inSingle := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inDouble {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '"' {
			inDouble = true
		} else if c == '\'' {
			inSingle = true
		} else if c == '#' {
			return line[:i]
		}
	}
	return line
}

func parseTOMLKeyVal(line string) (string, string, bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:eq])
	val := strings.TrimSpace(line[eq+1:])
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	return key, val, true
}

func isCargoBuildCmd(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	base := filepath.Base(argv[0])
	return base == "cargo" || base == "cargo.exe"
}

func cmdUsesPlaceholder(argv []string, placeholder string) bool {
	for _, tok := range argv {
		if strings.Contains(tok, placeholder) {
			return true
		}
	}
	return false
}

func envLookup(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return strings.TrimPrefix(kv, prefix), true
		}
	}
	return "", false
}

// resolveBuildBinary resolves an explicit build.binary path, honoring CARGO_TARGET_DIR when
// relBinary begins with "target/".
func resolveBuildBinary(cmdDir, workDir, relBinary string, env []string) (string, error) {
	norm := filepath.ToSlash(filepath.Clean(relBinary))
	var candidates []string
	if strings.HasPrefix(norm, "target/") {
		if targetDir, ok := envLookup(env, "CARGO_TARGET_DIR"); ok && strings.TrimSpace(targetDir) != "" {
			suffix := strings.TrimPrefix(norm, "target/")
			if filepath.IsAbs(targetDir) {
				candidates = append(candidates, filepath.Join(targetDir, filepath.FromSlash(suffix)))
			} else {
				candidates = append(candidates, filepath.Join(cmdDir, targetDir, filepath.FromSlash(suffix)))
				candidates = append(candidates, filepath.Join(workDir, targetDir, filepath.FromSlash(suffix)))
			}
		}
	}
	candidates = append(candidates, filepath.Join(cmdDir, filepath.FromSlash(norm)))
	if workDir != cmdDir {
		candidates = append(candidates, filepath.Join(workDir, filepath.FromSlash(norm)))
	}

	for _, c := range candidates {
		fi, err := os.Stat(c)
		if err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("build.binary %q not found after build (checked %s)", relBinary, strings.Join(candidates, ", "))
}

// inferCargoBuildBinary resolves the Cargo output binary path when build.cmd invokes `cargo build`
// without an explicit build.binary or ${BIN} placeholder.
func inferCargoBuildBinary(cmdDir, workDir string, argv, env []string) (string, bool) {
	if !isCargoBuildCmd(argv) {
		return "", false
	}
	profile := "debug"
	var targetTriple, binName, pkgName string
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch {
		case tok == "--release" || tok == "-r":
			profile = "release"
		case tok == "--profile" && i+1 < len(argv):
			i++
			profile = argv[i]
		case strings.HasPrefix(tok, "--profile="):
			profile = strings.TrimPrefix(tok, "--profile=")
		case tok == "--target" && i+1 < len(argv):
			i++
			targetTriple = argv[i]
		case strings.HasPrefix(tok, "--target="):
			targetTriple = strings.TrimPrefix(tok, "--target=")
		case tok == "--bin" && i+1 < len(argv):
			i++
			binName = argv[i]
		case strings.HasPrefix(tok, "--bin="):
			binName = strings.TrimPrefix(tok, "--bin=")
		case (tok == "-p" || tok == "--package") && i+1 < len(argv):
			i++
			pkgName = argv[i]
		case strings.HasPrefix(tok, "--package="):
			pkgName = strings.TrimPrefix(tok, "--package=")
		}
	}
	if binName == "" {
		det := detectCargoRepo(workDir)
		if pkgName != "" {
			for _, c := range det.crates {
				if c.packageName == pkgName && len(c.binNames) > 0 {
					binName = c.binNames[0]
					break
				}
			}
		}
		if binName == "" {
			binName = det.primaryBin
		}
	}
	if binName == "" {
		return "", false
	}

	var rel string
	if targetTriple != "" {
		rel = filepath.ToSlash(filepath.Join("target", targetTriple, profile, binName))
	} else {
		rel = filepath.ToSlash(filepath.Join("target", profile, binName))
	}
	resolved, err := resolveBuildBinary(cmdDir, workDir, rel, env)
	if err != nil {
		return "", false
	}
	return resolved, true
}

type cargoArtifactMsg struct {
	Reason string `json:"reason"`
	Target struct {
		Kind []string `json:"kind"`
		Name string   `json:"name"`
	} `json:"target"`
	Profile struct {
		Test bool `json:"test"`
	} `json:"profile"`
	Executable string `json:"executable"`
}

// selectCargoTestExecutable parses NDJSON output from `cargo test --no-run --message-format=json`
// and selects the compiled libtest binary matching testTarget / testPattern.
func selectCargoTestExecutable(ctx context.Context, stdout []byte, testTarget, testPattern string, env []string) (string, error) {
	type candidate struct {
		exe  string
		name string
		kind string
	}
	var cands []candidate
	seen := make(map[string]struct{})

	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var msg cargoArtifactMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}
		if msg.Reason != "compiler-artifact" || !msg.Profile.Test || strings.TrimSpace(msg.Executable) == "" {
			continue
		}
		if _, dup := seen[msg.Executable]; dup {
			continue
		}
		seen[msg.Executable] = struct{}{}
		kind := ""
		if len(msg.Target.Kind) > 0 {
			kind = msg.Target.Kind[0]
		}
		cands = append(cands, candidate{
			exe:  msg.Executable,
			name: msg.Target.Name,
			kind: kind,
		})
	}
	if len(cands) == 0 {
		return "", errors.New("cargo test --no-run produced no test executable")
	}
	if testTarget != "" {
		for _, c := range cands {
			if c.name == testTarget {
				return c.exe, nil
			}
		}
	}
	if len(cands) == 1 {
		return cands[0].exe, nil
	}

	// When multiple test binaries exist (e.g. lib + integration tests), probe `--list`
	// to pick the binary that actually contains tests matching testPattern.
	for _, c := range cands {
		if rustTestBinaryMatches(ctx, c.exe, testPattern, env) {
			return c.exe, nil
		}
	}
	// Fallback deterministic preference: integration "test" -> "lib" -> "bin" -> first.
	for _, wantKind := range []string{"test", "lib", "bin"} {
		for _, c := range cands {
			if c.kind == wantKind {
				return c.exe, nil
			}
		}
	}
	return cands[0].exe, nil
}

func rustTestBinaryMatches(ctx context.Context, exe, pattern string, env []string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	args := []string{"--list"}
	if strings.TrimSpace(pattern) != "" {
		args = append(args, strings.TrimSpace(pattern))
	}
	cmd := exec.CommandContext(probeCtx, exe, args...)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if strings.HasSuffix(strings.TrimSpace(sc.Text()), ": test") {
			return true
		}
	}
	return false
}
