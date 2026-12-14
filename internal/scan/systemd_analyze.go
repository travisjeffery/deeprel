package scan

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/travisjeffery/deeprel/internal/schema"
)

type systemdEntry struct {
	key   string
	value string
	line  int
}

type systemdUnit struct {
	sections     map[string]map[string]systemdEntry
	sectionLines map[string]int
}

func parseSystemdUnit(src string) *systemdUnit {
	u := &systemdUnit{
		sections:     make(map[string]map[string]systemdEntry),
		sectionLines: make(map[string]int),
	}
	lines := strings.Split(src, "\n")
	section := ""
	var pendingKey string
	var pendingVal strings.Builder
	pendingLine := 0

	flushPending := func() {
		if pendingKey == "" || section == "" {
			pendingKey = ""
			pendingVal.Reset()
			pendingLine = 0
			return
		}
		if _, ok := u.sections[section]; !ok {
			u.sections[section] = make(map[string]systemdEntry)
		}
		u.sections[section][strings.ToLower(pendingKey)] = systemdEntry{
			key:   pendingKey,
			value: strings.TrimSpace(pendingVal.String()),
			line:  pendingLine,
		}
		pendingKey = ""
		pendingVal.Reset()
		pendingLine = 0
	}

	for idx, rawLine := range lines {
		ln := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if pendingKey != "" {
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			cont := strings.HasSuffix(trimmed, `\`)
			part := strings.TrimSpace(strings.TrimSuffix(trimmed, `\`))
			if pendingVal.Len() > 0 && part != "" {
				pendingVal.WriteByte(' ')
			}
			pendingVal.WriteString(part)
			if !cont {
				flushPending()
			}
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			if _, exists := u.sectionLines[section]; !exists {
				u.sectionLines[section] = ln
			}
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 || section == "" {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := strings.TrimSpace(trimmed[eq+1:])
		if strings.HasSuffix(val, `\`) {
			pendingKey = key
			pendingLine = ln
			pendingVal.WriteString(strings.TrimSpace(strings.TrimSuffix(val, `\`)))
			continue
		}
		if _, ok := u.sections[section]; !ok {
			u.sections[section] = make(map[string]systemdEntry)
		}
		u.sections[section][strings.ToLower(key)] = systemdEntry{
			key:   key,
			value: val,
			line:  ln,
		}
	}
	flushPending()
	return u
}

func (u *systemdUnit) get(section, key string) (systemdEntry, bool) {
	sec, ok := u.sections[strings.ToLower(section)]
	if !ok {
		return systemdEntry{}, false
	}
	e, ok := sec[strings.ToLower(key)]
	return e, ok
}

func (u *systemdUnit) sectionLine(section string) int {
	if ln, ok := u.sectionLines[strings.ToLower(section)]; ok {
		return ln
	}
	return 1
}

func analyzeSystemdFile(relPath, src string) []schema.Candidate {
	u := parseSystemdUnit(src)
	lines := strings.Split(src, "\n")
	ext := strings.ToLower(filepath.Ext(relPath))
	unitBase := filepath.Base(relPath)

	locAt := func(line int, sym string) schema.Location {
		if line < 1 || line > len(lines) {
			line = 1
		}
		return schema.Location{
			File:    relPath,
			Line:    line,
			Symbol:  sym,
			Snippet: lineSnippet(lines, line),
		}
	}

	var out []schema.Candidate
	switch ext {
	case ".service":
		svcLine := u.sectionLine("service")
		unitLine := u.sectionLine("unit")
		typeEntry, _ := u.get("service", "type")
		svcType := strings.ToLower(strings.TrimSpace(typeEntry.value))
		if svcType == "" {
			svcType = "simple"
		}
		_, hasExecStart := u.get("service", "execstart")
		if !hasExecStart {
			return nil
		}

		// KillMode=process or KillMode=none allows surviving child processes across stop/restart.
		if km, ok := u.get("service", "killmode"); ok {
			kmVal := strings.ToLower(strings.TrimSpace(km.value))
			if kmVal == "process" || kmVal == "none" {
				sev := "medium"
				if kmVal == "none" {
					sev = "high"
				}
				out = append(out, schema.Candidate{
					Class:      schema.ClassStateMachineRace,
					Title:      fmt.Sprintf("Systemd service uses KillMode=%s leaving surviving child processes", kmVal),
					Summary:    fmt.Sprintf("Unit %s configures KillMode=%s; descendant processes outlive service stop/restart and can race with subsequent runs over files, locks, or sockets.", unitBase, kmVal),
					Severity:   sev,
					Confidence: 0.82,
					Locations:  []schema.Location{locAt(km.line, "[Service].KillMode")},
					Sources:    []string{"static"},
					Evidence:   []string{fmt.Sprintf("KillMode=%s allows orphaned child processes to survive stop/restart", kmVal)},
				})
			}
		}

		if svcType == "oneshot" {
			// Systemd defaults Type=oneshot TimeoutStartSec to infinity; TimeoutSec= sets both start and stop.
			ts, hasTS := u.get("service", "timeoutstartsec")
			if !hasTS {
				ts, hasTS = u.get("service", "timeoutsec")
			}
			tsVal := strings.ToLower(strings.TrimSpace(ts.value))
			if !hasTS || tsVal == "" || tsVal == "0" || tsVal == "infinity" {
				ln := svcLine
				if hasTS {
					ln = ts.line
				}
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "Oneshot systemd service has unbounded TimeoutStartSec",
					Summary:    fmt.Sprintf("Unit %s is Type=oneshot without a bounded TimeoutStartSec; systemd defaults oneshot start timeout to infinity, so a hung run blocks future timer triggers indefinitely.", unitBase),
					Severity:   "high",
					Confidence: 0.85,
					Locations:  []schema.Location{locAt(ln, "[Service].TimeoutStartSec")},
					Sources:    []string{"static"},
					Evidence:   []string{"Type=oneshot lacks bounded TimeoutStartSec (defaults to infinity)"},
				})
			}
			return out
		}

		// Long-running service checks (simple, exec, forking, notify, dbus, idle).
		restart, hasRestart := u.get("service", "restart")
		restartVal := strings.ToLower(strings.TrimSpace(restart.value))
		restartActive := hasRestart && restartVal != "" && restartVal != "no"

		if !restartActive {
			ln := svcLine
			if hasRestart {
				ln = restart.line
			}
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "Long-running systemd service lacks Restart policy",
				Summary:    fmt.Sprintf("Unit %s (Type=%s) does not configure Restart=on-failure/always; an unexpected crash or OOM leaves the service permanently down.", unitBase, svcType),
				Severity:   "high",
				Confidence: 0.82,
				Locations:  []schema.Location{locAt(ln, "[Service].Restart")},
				Sources:    []string{"static"},
				Evidence:   []string{"long-running [Service] missing active Restart= directive"},
			})
		} else {
			rs, hasRS := u.get("service", "restartsec")
			rsVal := strings.ToLower(strings.TrimSpace(rs.value))
			if !hasRS || rsVal == "" || rsVal == "0" || rsVal == "0s" || rsVal == "0ms" {
				ln := restart.line
				if hasRS {
					ln = rs.line
				}
				out = append(out, schema.Candidate{
					Class:      schema.ClassNonIdempotentRetry,
					Title:      "Systemd service restarts without RestartSec backoff",
					Summary:    fmt.Sprintf("Unit %s enables Restart=%s without a non-zero RestartSec backoff, risking hot crash loops and rapid start-limit lockout.", unitBase, restartVal),
					Severity:   "medium",
					Confidence: 0.80,
					Locations:  []schema.Location{locAt(ln, "[Service].RestartSec")},
					Sources:    []string{"static"},
					Evidence:   []string{fmt.Sprintf("Restart=%s without non-zero RestartSec", restartVal)},
				})
			}

			sli, hasSLI := u.get("unit", "startlimitintervalsec")
			if !hasSLI {
				sli, hasSLI = u.get("unit", "startlimitinterval")
			}
			_, hasSLB := u.get("unit", "startlimitburst")
			if !hasSLI && !hasSLB {
				out = append(out, schema.Candidate{
					Class:      schema.ClassNonIdempotentRetry,
					Title:      "Restarting systemd service omits StartLimitIntervalSec/StartLimitBurst",
					Summary:    fmt.Sprintf("Unit %s sets Restart=%s without explicit StartLimitIntervalSec/StartLimitBurst in [Unit], relying on systemd's default 5-starts-in-10s lockout budget.", unitBase, restartVal),
					Severity:   "medium",
					Confidence: 0.76,
					Locations:  []schema.Location{locAt(unitLine, "[Unit].StartLimit")},
					Sources:    []string{"static"},
					Evidence:   []string{"Restart= enabled without explicit StartLimitIntervalSec/StartLimitBurst budget"},
				})
			} else if hasSLI && (strings.TrimSpace(sli.value) == "0" || strings.TrimSpace(sli.value) == "0s") && (!hasRS || rsVal == "0" || rsVal == "0s") {
				out = append(out, schema.Candidate{
					Class:      schema.ClassNonIdempotentRetry,
					Title:      "Systemd service disables StartLimitIntervalSec without RestartSec backoff",
					Summary:    fmt.Sprintf("Unit %s sets StartLimitIntervalSec=0 with no RestartSec delay, allowing unbounded tight crash-restart loops.", unitBase),
					Severity:   "high",
					Confidence: 0.84,
					Locations:  []schema.Location{locAt(sli.line, "[Unit].StartLimitIntervalSec")},
					Sources:    []string{"static"},
					Evidence:   []string{"StartLimitIntervalSec=0 combined with missing/zero RestartSec"},
				})
			}
		}

		tstop, hasTStop := u.get("service", "timeoutstopsec")
		if !hasTStop {
			tstop, hasTStop = u.get("service", "timeoutsec")
		}
		tstopVal := strings.ToLower(strings.TrimSpace(tstop.value))
		if !hasTStop || tstopVal == "" || tstopVal == "0" || tstopVal == "infinity" {
			ln := svcLine
			if hasTStop {
				ln = tstop.line
			}
			out = append(out, schema.Candidate{
				Class:      schema.ClassPartialWriteIOTimeout,
				Title:      "Long-running systemd service lacks bounded TimeoutStopSec",
				Summary:    fmt.Sprintf("Unit %s does not set a bounded TimeoutStopSec; graceful shutdown may hang indefinitely or be abruptly SIGKILLed under default timeout.", unitBase),
				Severity:   "medium",
				Confidence: 0.76,
				Locations:  []schema.Location{locAt(ln, "[Service].TimeoutStopSec")},
				Sources:    []string{"static"},
				Evidence:   []string{"long-running [Service] missing bounded TimeoutStopSec"},
			})
		}

	case ".socket":
		sockLine := u.sectionLine("socket")
		if acc, ok := u.get("socket", "accept"); ok && strings.EqualFold(strings.TrimSpace(acc.value), "yes") {
			if _, hasMax := u.get("socket", "maxconnections"); !hasMax {
				out = append(out, schema.Candidate{
					Class:      schema.ClassPartialWriteIOTimeout,
					Title:      "Systemd Accept=yes socket lacks MaxConnections cap",
					Summary:    fmt.Sprintf("Socket unit %s enables Accept=yes without MaxConnections, allowing connection storms to spawn unbounded service instances.", unitBase),
					Severity:   "medium",
					Confidence: 0.80,
					Locations:  []schema.Location{locAt(acc.line, "[Socket].MaxConnections")},
					Sources:    []string{"static"},
					Evidence:   []string{"Accept=yes without MaxConnections bound"},
				})
			}
		}
		if ros, ok := u.get("socket", "removeonstop"); ok && strings.EqualFold(strings.TrimSpace(ros.value), "no") {
			out = append(out, schema.Candidate{
				Class:      schema.ClassStaleRestoreReopen,
				Title:      "Systemd socket disables RemoveOnStop leaving stale socket paths",
				Summary:    fmt.Sprintf("Socket unit %s sets RemoveOnStop=no, leaving stale Unix socket nodes on disk after stop.", unitBase),
				Severity:   "medium",
				Confidence: 0.78,
				Locations:  []schema.Location{locAt(ros.line, "[Socket].RemoveOnStop")},
				Sources:    []string{"static"},
				Evidence:   []string{"RemoveOnStop=no leaves stale socket file on stop"},
			})
		}
		_ = sockLine

	case ".timer":
		timerLine := u.sectionLine("timer")
		cal, hasCal := u.get("timer", "oncalendar")
		pers, hasPers := u.get("timer", "persistent")
		desc, _ := u.get("unit", "description")
		nameDesc := strings.ToLower(unitBase + " " + desc.value)
		isDurableJob := strings.Contains(nameDesc, "backup") ||
			strings.Contains(nameDesc, "restore") ||
			strings.Contains(nameDesc, "checkpoint") ||
			strings.Contains(nameDesc, "snapshot") ||
			strings.Contains(nameDesc, "sync") ||
			strings.Contains(nameDesc, "audit")
		if hasCal && isDurableJob && (!hasPers || !strings.EqualFold(strings.TrimSpace(pers.value), "true")) {
			out = append(out, schema.Candidate{
				Class:      schema.ClassCrashAfterSideEffect,
				Title:      "Durable maintenance timer omits Persistent=true catch-up",
				Summary:    fmt.Sprintf("Timer %s schedules %s without Persistent=true; runs missed during downtime or suspend are silently skipped.", unitBase, cal.value),
				Severity:   "medium",
				Confidence: 0.75,
				Locations:  []schema.Location{locAt(cal.line, "[Timer].Persistent")},
				Sources:    []string{"static"},
				Evidence:   []string{"OnCalendar durable maintenance timer lacks Persistent=true"},
			})
		}
		_ = timerLine
	}

	return out
}
