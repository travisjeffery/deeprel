package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

const (
	DefaultMaxScanFiles       = 4096
	MaxScanFiles              = DefaultMaxScanFiles // default file scan cap alias
	MaxScanFilesLimit         = 100000              // hard upper bound on configurable --max-files
	MaxScanFileBytes          = 512 << 10           // 512 KiB per file
	DefaultSummaryFileBytes   = 16 << 10            // 16 KiB per file summary
	DefaultSummaryTotalBytes  = 256 << 10           // 256 KiB total summary payload budget
	MaxSummaryTotalBytesLimit = 2 << 20             // 2 MiB hard upper bound on summary payload budget
)

// FileSummary provides bounded, UTF-8-valid repository context to pluggable Stage 1 LLM scanners.
type FileSummary struct {
	Path       string `json:"path"`
	Language   string `json:"language,omitempty"`
	TotalBytes int    `json:"total_bytes,omitempty"`
	TotalLines int    `json:"total_lines,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Content    string `json:"content"`
}

// Request is passed to a pluggable Stage 1 Scanner provider.
type Request struct {
	TargetRoot     string             `json:"target_root"`
	Includes       []string           `json:"includes,omitempty"`
	Files          []FileSummary      `json:"files"`
	StaticFindings []schema.Candidate `json:"static_findings,omitempty"`
}

// Scanner is the pluggable Stage 1 hazard discovery provider interface.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, req Request) ([]schema.Candidate, error)
}

// Options configures Stage 1 repository scanning.
type Options struct {
	TargetDir            string
	Includes             []string // optional path prefixes or globs (repeatable or comma-separated)
	Provider             Scanner  // optional; nil runs static analysis only
	MaxFiles             int      // optional file cap (default DefaultMaxScanFiles, max MaxScanFilesLimit)
	IncludeGenerated     bool     // optional; when false (default), skips generated Go files
	MaxSummaryFileBytes  int      // optional per-file budget for FileSummary (default 16 KiB)
	MaxSummaryTotalBytes int      // optional total budget across all FileSummary payloads (default 256 KiB)
}

// Run executes Stage 1 discovery: static polyglot repository mapping, optional pluggable LLM scanning,
// and deterministic clustering/deduplication into Reliability Candidate v1 JSON.
func Run(ctx context.Context, opts Options) (*schema.ScanReport, error) {
	if err := schema.ValidateTargetPath(opts.TargetDir); err != nil {
		return nil, fmt.Errorf("invalid scan target: %w", err)
	}
	absTarget, err := filepath.Abs(opts.TargetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve scan target: %w", err)
	}

	includes, err := normalizeIncludes(opts.Includes)
	if err != nil {
		return nil, fmt.Errorf("invalid --include filter: %w", err)
	}

	maxFiles := opts.MaxFiles
	if maxFiles < 0 {
		return nil, fmt.Errorf("max files must be >= 0 (got %d)", maxFiles)
	}
	if maxFiles == 0 {
		maxFiles = DefaultMaxScanFiles
	}
	if maxFiles > MaxScanFilesLimit {
		return nil, fmt.Errorf("max files (%d) exceeds limit (%d)", maxFiles, MaxScanFilesLimit)
	}

	fileBudget := opts.MaxSummaryFileBytes
	if fileBudget <= 0 {
		fileBudget = DefaultSummaryFileBytes
	}
	totalBudget := opts.MaxSummaryTotalBytes
	if totalBudget <= 0 {
		totalBudget = DefaultSummaryTotalBytes
	}
	if totalBudget > MaxSummaryTotalBytesLimit {
		return nil, fmt.Errorf("max summary total bytes (%d) exceeds limit (%d)", totalBudget, MaxSummaryTotalBytesLimit)
	}
	if fileBudget > totalBudget {
		fileBudget = totalBudget
	}

	staticFindings, summaries, stats, err := scanStatic(absTarget, includes, maxFiles, opts.IncludeGenerated, fileBudget, totalBudget)
	if err != nil {
		return nil, err
	}

	allRaw := append([]schema.Candidate(nil), staticFindings...)
	providerName := "static"

	if opts.Provider != nil {
		providerName = "static+" + opts.Provider.Name()
		llmFindings, err := opts.Provider.Scan(ctx, Request{
			TargetRoot:     absTarget,
			Includes:       includes,
			Files:          summaries,
			StaticFindings: staticFindings,
		})
		if err != nil {
			return nil, fmt.Errorf("scanner provider %s: %w", opts.Provider.Name(), err)
		}
		for _, c := range llmFindings {
			if !schema.ValidFailureClass(c.Class) {
				continue
			}
			if len(c.Sources) == 0 {
				c.Sources = []string{"llm:" + opts.Provider.Name()}
			}
			allRaw = append(allRaw, c)
		}
	}

	clustered := ClusterAndDedupe(allRaw)
	stats.RawFindings = len(allRaw)
	stats.ClusteredCount = len(clustered)

	var warnings []string
	if stats.Truncated {
		warnings = append(warnings, fmt.Sprintf(
			"scan truncated at max_files=%d: %d of %d matching files skipped by cap (scanned %d); pass --max-files or --include to widen coverage",
			stats.MaxFiles, stats.FilesSkippedCap, stats.FilesTotal, stats.FilesScanned,
		))
	}

	return &schema.ScanReport{
		Schema:     schema.SchemaVersion1,
		Kind:       "reliability-scan",
		Target:     opts.TargetDir,
		Provider:   providerName,
		Includes:   includes,
		Warnings:   warnings,
		Candidates: clustered,
		Stats:      stats,
	}, nil
}

// ClusterAndDedupe merges raw static and LLM candidates deterministically by
// (class, primary file, symbol or line cluster) and assigns stable SHA-256 candidate IDs.
func ClusterAndDedupe(raw []schema.Candidate) []schema.Candidate {
	type bucket struct {
		class      schema.FailureClass
		title      string
		summary    string
		severity   string
		confidence float64
		invariant  string
		schedule   []schema.Step
		locMap     map[string]schema.Location
		sources    map[string]struct{}
		evidence   map[string]struct{}
	}

	buckets := make(map[string]*bucket)
	for _, c := range raw {
		if !schema.ValidFailureClass(c.Class) {
			continue
		}
		key := clusterKey(c)
		b, ok := buckets[key]
		if !ok {
			b = &bucket{
				class:      c.Class,
				title:      strings.TrimSpace(c.Title),
				summary:    strings.TrimSpace(c.Summary),
				severity:   normalizeSeverity(c.Severity),
				confidence: clampConfidence(c.Confidence),
				invariant:  strings.TrimSpace(c.Invariant),
				schedule:   c.SuggestedSchedule,
				locMap:     make(map[string]schema.Location),
				sources:    make(map[string]struct{}),
				evidence:   make(map[string]struct{}),
			}
			buckets[key] = b
		} else {
			if severityRank(c.Severity) > severityRank(b.severity) {
				b.severity = normalizeSeverity(c.Severity)
				if strings.TrimSpace(c.Title) != "" {
					b.title = strings.TrimSpace(c.Title)
				}
				if strings.TrimSpace(c.Summary) != "" {
					b.summary = strings.TrimSpace(c.Summary)
				}
			}
			if c.Confidence > b.confidence {
				b.confidence = clampConfidence(c.Confidence)
			}
			if b.title == "" && strings.TrimSpace(c.Title) != "" {
				b.title = strings.TrimSpace(c.Title)
			}
			if b.summary == "" && strings.TrimSpace(c.Summary) != "" {
				b.summary = strings.TrimSpace(c.Summary)
			}
			if b.invariant == "" && strings.TrimSpace(c.Invariant) != "" {
				b.invariant = strings.TrimSpace(c.Invariant)
			}
			if len(b.schedule) == 0 && len(c.SuggestedSchedule) > 0 {
				b.schedule = c.SuggestedSchedule
			}
		}
		for _, loc := range c.Locations {
			loc.File = normalizeLocationFile(loc.File)
			if loc.Line < 0 {
				loc.Line = 0
			}
			lk := fmt.Sprintf("%s:%d:%s", loc.File, loc.Line, loc.Symbol)
			if _, exists := b.locMap[lk]; !exists {
				b.locMap[lk] = loc
			}
		}
		for _, s := range c.Sources {
			if s != "" {
				b.sources[s] = struct{}{}
			}
		}
		for _, e := range c.Evidence {
			if e != "" {
				b.evidence[e] = struct{}{}
			}
		}
	}

	out := make([]schema.Candidate, 0, len(buckets))
	for key, b := range buckets {
		locs := make([]schema.Location, 0, len(b.locMap))
		for _, l := range b.locMap {
			locs = append(locs, l)
		}
		sort.Slice(locs, func(i, j int) bool {
			if locs[i].File != locs[j].File {
				return locs[i].File < locs[j].File
			}
			if locs[i].Line != locs[j].Line {
				return locs[i].Line < locs[j].Line
			}
			return locs[i].Symbol < locs[j].Symbol
		})

		sources := sortedSet(b.sources)
		evidence := sortedSet(b.evidence)
		conf := b.confidence
		if len(sources) > 1 {
			conf = math.Min(0.99, conf+0.05*float64(len(sources)-1))
		}
		conf = math.Round(conf*100) / 100

		sum := sha256.Sum256([]byte(key))
		id := "cand-" + hex.EncodeToString(sum[:6])

		title := b.title
		if title == "" {
			title = string(b.class) + " hazard"
		}

		out = append(out, schema.Candidate{
			ID:                id,
			Class:             b.class,
			Title:             title,
			Summary:           b.summary,
			Severity:          b.severity,
			Confidence:        conf,
			Locations:         locs,
			Sources:           sources,
			Invariant:         b.invariant,
			SuggestedSchedule: b.schedule,
			Evidence:          evidence,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if si, sj := severityRank(out[i].Severity), severityRank(out[j].Severity); si != sj {
			return si > sj
		}
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		fi, fj := primaryFile(out[i]), primaryFile(out[j])
		if fi != fj {
			return fi < fj
		}
		li, lj := primaryLine(out[i]), primaryLine(out[j])
		if li != lj {
			return li < lj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func clusterKey(c schema.Candidate) string {
	file := ""
	sym := ""
	lineBucket := 0
	if len(c.Locations) > 0 {
		file = normalizeLocationFile(c.Locations[0].File)
		sym = c.Locations[0].Symbol
		if c.Locations[0].Line > 0 {
			lineBucket = c.Locations[0].Line / 15
		}
	}
	if sym != "" {
		return fmt.Sprintf("%s|%s|%s", c.Class, file, sym)
	}
	return fmt.Sprintf("%s|%s|L%d", c.Class, file, lineBucket)
}

func normalizeLocationFile(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.ToSlash(filepath.Clean(p))
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "high"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func clampConfidence(c float64) float64 {
	if c <= 0 {
		return 0.5
	}
	if c > 1 {
		return 1.0
	}
	return c
}

func sortedSet(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func primaryFile(c schema.Candidate) string {
	if len(c.Locations) == 0 {
		return ""
	}
	return c.Locations[0].File
}

func primaryLine(c schema.Candidate) int {
	if len(c.Locations) == 0 {
		return 0
	}
	return c.Locations[0].Line
}
