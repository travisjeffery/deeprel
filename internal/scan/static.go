package scan

import (
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/travisjeffery/deeprel/internal/schema"
)

type fileKind string

const (
	kindGo      fileKind = "go"
	kindRust    fileKind = "rust"
	kindJS      fileKind = "js"
	kindTS      fileKind = "ts"
	kindSystemd fileKind = "systemd"
	kindConfig  fileKind = "config"
)

type scannedFile struct {
	fullPath string
	relPath  string
	kind     fileKind
}

type loadedDoc struct {
	relPath string
	kind    fileKind
	src     string
	lines   int
}

func scanStatic(absRoot string, includes []string, maxFiles int, includeGenerated bool, summaryFileCap, summaryTotalCap int) ([]schema.Candidate, []FileSummary, schema.ScanStats, error) {
	var (
		findings []schema.Candidate
		docs     []loadedDoc
		stats    schema.ScanStats
	)
	if maxFiles <= 0 {
		maxFiles = DefaultMaxScanFiles
	}

	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, nil, stats, fmt.Errorf("stat scan target: %w", err)
	}

	var matched []scannedFile
	if !info.IsDir() {
		base := filepath.Base(absRoot)
		rel := filepath.ToSlash(base)
		kind, ok := classifyFile(base)
		if ok && matchesAnyInclude(rel, includes) {
			if kind == kindGo && !includeGenerated && isGeneratedGoFile(absRoot, base) {
				stats.FilesSkippedGen++
				stats.SkippedFiles++
			} else {
				matched = append(matched, scannedFile{
					fullPath: absRoot,
					relPath:  rel,
					kind:     kind,
				})
			}
		}
	} else {
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			realRoot = absRoot
		}
		_, cargoErr := os.Stat(filepath.Join(absRoot, "Cargo.toml"))
		hasCargoRoot := cargoErr == nil
		includeMentionsTests := includesMentionSegment(includes, "tests")

		err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if shouldSkipDir(p, d.Name(), p == absRoot, absRoot, hasCargoRoot) {
					return filepath.SkipDir
				}
				return nil
			}
			kind, ok := classifyFile(d.Name())
			if !ok {
				return nil
			}
			rel, err := filepath.Rel(absRoot, p)
			if err != nil {
				rel = filepath.Base(p)
			}
			rel = filepath.ToSlash(rel)
			if kind == kindRust && !includeMentionsTests && isRustIntegrationTestPath(rel) {
				return nil
			}
			if !matchesAnyInclude(rel, includes) {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				resolved, err := filepath.EvalSymlinks(p)
				if err != nil || !isWithinRoot(realRoot, resolved) {
					stats.SkippedFiles++
					return nil
				}
				fi, err := os.Stat(resolved)
				if err != nil || fi.IsDir() {
					stats.SkippedFiles++
					return nil
				}
			}
			if kind == kindGo && !includeGenerated && isGeneratedGoFile(p, d.Name()) {
				stats.FilesSkippedGen++
				stats.SkippedFiles++
				return nil
			}
			matched = append(matched, scannedFile{
				fullPath: p,
				relPath:  rel,
				kind:     kind,
			})
			return nil
		})
		if err != nil {
			return nil, nil, stats, fmt.Errorf("walk target dir: %w", err)
		}
	}

	sort.Slice(matched, func(i, j int) bool {
		return matched[i].relPath < matched[j].relPath
	})

	stats.FilesTotal = len(matched)
	stats.MaxFiles = maxFiles
	if len(matched) > maxFiles {
		skipped := len(matched) - maxFiles
		stats.FilesSkippedCap = skipped
		stats.SkippedFiles += skipped
		stats.Truncated = true
		matched = matched[:maxFiles]
	}

	fset := token.NewFileSet()
	var parsedGo []parsedGoFile
	for _, sf := range matched {
		fi, err := os.Stat(sf.fullPath)
		if err != nil || fi.IsDir() || fi.Size() > MaxScanFileBytes {
			stats.SkippedFiles++
			continue
		}
		raw, err := os.ReadFile(sf.fullPath)
		if err != nil || !utf8.Valid(raw) {
			stats.SkippedFiles++
			continue
		}
		src := string(raw)
		stats.FilesScanned++
		docs = append(docs, loadedDoc{
			relPath: sf.relPath,
			kind:    sf.kind,
			src:     src,
			lines:   strings.Count(src, "\n") + 1,
		})

		switch sf.kind {
		case kindGo:
			parsed, err := parser.ParseFile(fset, sf.fullPath, raw, parser.ParseComments)
			if err != nil {
				stats.SkippedFiles++
				continue
			}
			stats.GoFilesParsed++
			parsedGo = append(parsedGo, parsedGoFile{
				relPath: sf.relPath,
				src:     src,
				file:    parsed,
			})
		case kindRust:
			stats.RustFilesScanned++
			findings = append(findings, analyzeRustFile(sf.relPath, src)...)
		case kindJS:
			stats.JSFilesScanned++
			findings = append(findings, analyzeJSFile(sf.relPath, src)...)
		case kindTS:
			stats.TSFilesScanned++
			findings = append(findings, analyzeJSFile(sf.relPath, src)...)
		case kindSystemd:
			stats.SystemdFilesScanned++
			findings = append(findings, analyzeSystemdFile(sf.relPath, src)...)
		case kindConfig:
			stats.ConfigFilesScanned++
			findings = append(findings, analyzeConfigFile(sf.relPath, src)...)
		}
	}

	if len(parsedGo) > 0 {
		findings = append(findings, analyzeGoFiles(fset, parsedGo)...)
	}

	summaries := buildFileSummaries(docs, summaryFileCap, summaryTotalCap)
	return findings, summaries, stats, nil
}

func shouldSkipDir(dirPath, name string, isRoot bool, absRoot string, hasCargoRoot bool) bool {
	if isRoot {
		return false
	}
	switch name {
	case ".git", "vendor", "node_modules", "dist", "build":
		return true
	case "target":
		return isRustTargetDir(dirPath, absRoot, hasCargoRoot)
	}
	return strings.HasPrefix(name, ".")
}

func isRustTargetDir(dirPath, absRoot string, hasCargoRoot bool) bool {
	parent := filepath.Dir(dirPath)
	if hasCargoRoot && parent == absRoot {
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

func isGeneratedGoFile(fullPath, baseName string) bool {
	if strings.HasSuffix(strings.ToLower(baseName), "_gen.go") {
		return true
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return false
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil || len(buf) == 0 {
		return false
	}
	return hasGeneratedGoHeader(buf)
}

func hasGeneratedGoHeader(raw []byte) bool {
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	inBlock := false
	for _, lineBytes := range bytes.Split(raw, []byte("\n")) {
		line := strings.TrimSuffix(string(lineBytes), "\r")
		trimmed := strings.TrimSpace(line)
		if inBlock {
			if end := strings.Index(trimmed, "*/"); end >= 0 {
				inBlock = false
				rest := strings.TrimSpace(trimmed[end+2:])
				if rest != "" && !strings.HasPrefix(rest, "//") && !strings.HasPrefix(rest, "/*") {
					return false
				}
			}
			continue
		}
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(line, "// Code generated ") && strings.HasSuffix(strings.TrimRight(line, " \t"), " DO NOT EDIT.") {
			return true
		}
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.HasPrefix(trimmed, "/*") {
			if !strings.Contains(trimmed[2:], "*/") {
				inBlock = true
			}
			continue
		}
		// Reached package declaration or non-comment code before any generated marker.
		return false
	}
	return false
}

func isRustIntegrationTestPath(rel string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "tests" || seg == "benches" {
			return true
		}
	}
	return false
}

func includesMentionSegment(includes []string, seg string) bool {
	for _, pat := range includes {
		for _, part := range strings.Split(filepath.ToSlash(pat), "/") {
			if part == seg {
				return true
			}
		}
	}
	return false
}

func classifyFile(name string) (fileKind, bool) {
	lower := strings.ToLower(name)
	if isTestFile(lower) {
		return "", false
	}
	switch strings.ToLower(filepath.Ext(lower)) {
	case ".go":
		return kindGo, true
	case ".rs":
		return kindRust, true
	case ".js", ".mjs":
		return kindJS, true
	case ".ts":
		return kindTS, true
	case ".service", ".timer", ".socket":
		return kindSystemd, true
	case ".toml", ".yaml", ".yml", ".json", ".conf", ".ini":
		return kindConfig, true
	default:
		return "", false
	}
}

func isTestFile(lowerName string) bool {
	for _, suf := range []string{
		"_test.go",
		"_test.rs",
		"_test.js",
		"_test.mjs",
		"_test.ts",
		".test.js",
		".test.mjs",
		".test.ts",
		".spec.js",
		".spec.mjs",
		".spec.ts",
	} {
		if strings.HasSuffix(lowerName, suf) {
			return true
		}
	}
	return false
}

func isWithinRoot(realRoot, target string) bool {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func normalizeIncludes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, entry := range raw {
		parts := strings.Split(entry, ",")
		for _, part := range parts {
			p := strings.TrimSpace(part)
			if p == "" {
				return nil, errors.New("empty include pattern")
			}
			if strings.ContainsRune(p, '\x00') {
				return nil, fmt.Errorf("include pattern %q contains NUL byte", p)
			}
			for _, r := range p {
				if r < 0x20 || r == 0x7f {
					return nil, fmt.Errorf("include pattern %q contains control character", p)
				}
			}
			if strings.Contains(p, `\`) {
				p = strings.ReplaceAll(p, `\`, "/")
			}
			if strings.HasPrefix(p, "/") {
				return nil, fmt.Errorf("include pattern %q must be relative", p)
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." {
					return nil, fmt.Errorf("include pattern %q must not contain parent traversal", part)
				}
			}
			p = path.Clean(p)
			if p == "" || p == "." {
				return nil, fmt.Errorf("include pattern %q is too broad or empty", part)
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." {
					return nil, fmt.Errorf("include pattern %q must not contain parent traversal", part)
				}
				if seg != "**" {
					if _, err := path.Match(seg, "sample"); err != nil {
						return nil, fmt.Errorf("invalid include glob %q: %w", part, err)
					}
				}
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func matchesAnyInclude(rel string, includes []string) bool {
	if len(includes) == 0 {
		return true
	}
	rel = filepath.ToSlash(strings.TrimPrefix(rel, "./"))
	for _, pat := range includes {
		if matchIncludePattern(pat, rel) {
			return true
		}
	}
	return false
}

func matchIncludePattern(pat, rel string) bool {
	if !hasGlobMeta(pat) {
		return rel == pat || strings.HasPrefix(rel, pat+"/")
	}
	if strings.Contains(pat, "**") {
		return matchDoubleStar(pat, rel)
	}
	if ok, err := path.Match(pat, rel); err == nil && ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		if ok, err := path.Match(pat, path.Base(rel)); err == nil && ok {
			return true
		}
	}
	return false
}

func hasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

func matchDoubleStar(pat, rel string) bool {
	pSegs := strings.Split(pat, "/")
	tSegs := strings.Split(rel, "/")
	m, n := len(pSegs), len(tSegs)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[m][n] = true
	for i := m - 1; i >= 0; i-- {
		if pSegs[i] == "**" {
			dp[i][n] = dp[i+1][n]
		}
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if pSegs[i] == "**" {
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
			} else if ok, err := path.Match(pSegs[i], tSegs[j]); err == nil && ok {
				dp[i][j] = dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

// buildFileSummaries applies deterministic fair-share (water-filling) byte budgeting across
// all scanned files so small config/systemd files are never starved by large source files.
func buildFileSummaries(docs []loadedDoc, fileCap, totalCap int) []FileSummary {
	if len(docs) == 0 {
		return nil
	}
	budgets := allocateSummaryBudgets(docs, fileCap, totalCap)
	out := make([]FileSummary, 0, len(docs))
	for i, d := range docs {
		content, truncated := truncateDeterministic(d.src, budgets[i], d.lines)
		out = append(out, FileSummary{
			Path:       d.relPath,
			Language:   string(d.kind),
			TotalBytes: len(d.src),
			TotalLines: d.lines,
			Truncated:  truncated,
			Content:    content,
		})
	}
	return out
}

func allocateSummaryBudgets(docs []loadedDoc, fileCap, totalCap int) []int {
	n := len(docs)
	budgets := make([]int, n)
	if totalCap <= 0 || fileCap <= 0 || n == 0 {
		return budgets
	}

	remaining := totalCap
	active := make([]int, 0, n)
	for i, d := range docs {
		desired := len(d.src)
		if desired > fileCap {
			desired = fileCap
		}
		if desired == 0 {
			continue
		}
		active = append(active, i)
	}

	// Deterministic water-filling: satisfy smaller files in full first, then distribute
	// remaining budget evenly across larger files (earlier sorted paths get +1 remainder byte).
	for len(active) > 0 && remaining > 0 {
		share := remaining / len(active)
		if share == 0 {
			for k := 0; k < remaining && k < len(active); k++ {
				budgets[active[k]]++
			}
			remaining = 0
			break
		}
		var nextActive []int
		progressed := false
		for _, idx := range active {
			desired := len(docs[idx].src)
			if desired > fileCap {
				desired = fileCap
			}
			need := desired - budgets[idx]
			if need <= share {
				budgets[idx] += need
				remaining -= need
				progressed = true
			} else {
				nextActive = append(nextActive, idx)
			}
		}
		if !progressed {
			// Every remaining active file wants more than share; divide remaining evenly.
			rem := remaining % len(active)
			for k, idx := range active {
				add := share
				if k < rem {
					add++
				}
				desired := len(docs[idx].src)
				if desired > fileCap {
					desired = fileCap
				}
				if budgets[idx]+add > desired {
					add = desired - budgets[idx]
				}
				budgets[idx] += add
				remaining -= add
			}
			break
		}
		active = nextActive
	}
	return budgets
}

func truncateDeterministic(src string, budget, totalLines int) (string, bool) {
	if len(src) <= budget {
		return src, false
	}
	if budget <= 0 {
		return "", true
	}

	// Preserve head (~65%) and tail (~35%) on clean line boundaries when budget allows,
	// so LLM scanners see both types/init and recovery/shutdown logic.
	const minForHeadTail = 256
	if budget >= minForHeadTail {
		markerProbe := fmt.Sprintf("\n... [truncated: omitted %d bytes / %d total lines] ...\n", len(src), totalLines)
		usable := budget - len(markerProbe)
		if usable >= 128 {
			headBudget := (usable * 65) / 100
			tailBudget := usable - headBudget
			head := trimUTF8PrefixOnLine(src, headBudget)
			tail := trimUTF8SuffixOnLine(src, tailBudget)
			if len(head)+len(tail) < len(src) {
				omittedBytes := len(src) - len(head) - len(tail)
				marker := fmt.Sprintf("\n... [truncated: omitted %d bytes / %d total lines] ...\n", omittedBytes, totalLines)
				if len(head)+len(marker)+len(tail) <= budget {
					return head + marker + tail, true
				}
			}
		}
	}

	return trimUTF8Prefix(src, budget), true
}

func trimUTF8PrefixOnLine(s string, maxBytes int) string {
	p := trimUTF8Prefix(s, maxBytes)
	if idx := strings.LastIndexByte(p, '\n'); idx > maxBytes/2 {
		return p[:idx]
	}
	return p
}

func trimUTF8SuffixOnLine(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	tail := s[start:]
	if idx := strings.IndexByte(tail, '\n'); idx >= 0 && idx < len(tail)/2 {
		return tail[idx+1:]
	}
	return tail
}

func trimUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func sliceLines(lines []string, startLine, endLine int) string {
	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(lines) {
		endLine = len(lines)
	}
	if startLine > endLine {
		return ""
	}
	return strings.Join(lines[startLine-1:endLine], "\n")
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

func lineSnippet(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[line-1])
	if len(s) > 160 {
		return trimUTF8Prefix(s, 157) + "..."
	}
	return s
}
