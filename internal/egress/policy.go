package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type evidenceTier uint8

const (
	evidenceNone evidenceTier = iota
	evidenceIncomplete
	evidenceAmbiguous
	evidenceStrong
)

// Only confirmed evidence in the actual transfer or ingested result can
// change session state. Keep the reason for denying the operation separate.
type evidenceSummary struct {
	tier         evidenceTier
	findings     []Finding
	lockFindings []Finding
}

func classifyEvidence(findings []Finding, incomplete bool) evidenceSummary {
	var ev evidenceSummary
	if incomplete {
		ev.tier = evidenceIncomplete
	}
	for _, f := range findings {
		if f.Action != ActionBlock || f.Advisory {
			continue
		}
		ev.findings = append(ev.findings, f)
		if f.ambiguous {
			if ev.tier < evidenceAmbiguous {
				ev.tier = evidenceAmbiguous
			}
			continue
		}
		ev.tier = evidenceStrong
		switch f.RuleID {
		case "shell.guard-tamper", "file.guard-state", "shell.sensitive-glob":
			// A denied state operation or unresolved pattern proves no disclosure.
		default:
			ev.lockFindings = append(ev.lockFindings, f)
		}
	}
	return ev
}

func (ev evidenceSummary) reasonCode() string {
	if ev.tier == evidenceAmbiguous {
		return ReasonPolicyAmbiguous
	}
	return ReasonPolicyBlock
}

type policyOutcome struct {
	decision string
	reason   string
	findings []Finding
	meta     EventMeta
	grounded bool
}

// Apply this exception only to locally supplied literals, before selecting
// a denial over incomplete inspection. File contents and URLs stay protected.
func localLiteral(f Finding) bool {
	return f.ambiguous && (f.Location == "shell-command" || (strings.HasPrefix(f.Location, "tool-arg:") && f.Location != "tool-arg:url"))
}

func extractShellCommandFromArgs(toolName string, args map[string]any) (string, bool) {
	lt := strings.ToLower(strings.TrimSpace(toolName))
	switch lt {
	case "bash", "shell", "sh", "terminal", "run_command", "run_shell_command":
		for _, k := range []string{"command", "CommandLine", "command_line", "cmd", "script"} {
			if cmd, ok := args[k].(string); ok && strings.TrimSpace(cmd) != "" {
				return cmd, true
			}
		}
	}
	return "", false
}

// Inspect escaped strings alongside the original JSON. Walk tokens in
// input order so the bounded extra text is deterministic for object payloads.
func expandJSONTextForScan(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') || !strings.Contains(trimmed, `\`) || !json.Valid([]byte(trimmed)) {
		return raw
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var extra strings.Builder
	const maxExtra = 2 << 20
	for extra.Len() < maxExtra {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		value, ok := tok.(string)
		if !ok || !strings.ContainsAny(value, "\"\\\n\r\t") {
			continue
		}
		extra.WriteByte('\n')
		extra.WriteString(value[:min(len(value), maxExtra-extra.Len())])
	}
	return raw + extra.String()
}

// evaluateTextPolicy runs the shared evidence & decision policy for prompts, HTTP requests,
// tool outputs, pre-read content, and retained-history boundaries. Never grounds sessions.
func (e *Engine) evaluateTextPolicy(text, cwd, location string, expandJSON bool) (policyOutcome, []Finding, error) {
	if strings.TrimSpace(text) == "" {
		return policyOutcome{decision: "allow"}, nil, nil
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
	defer cancel()
	findings, err := e.scanTextWithEmbeddedImages(ctx, text, cwd, location, expandJSON, ScanOptions{
		Profile:  ProfileCloudSession,
		RepoRoot: cwd,
	})
	if err != nil {
		return policyOutcome{}, nil, err
	}
	ev := classifyEvidence(findings, false)
	var warnings []Finding
	for _, f := range findings {
		if f.Action != ActionBlock || f.Advisory {
			warnings = append(warnings, f)
		}
	}
	elapsed := time.Since(start).Milliseconds()
	if ev.tier == evidenceNone {
		return policyOutcome{
			decision: "allow",
			meta:     EventMeta{ElapsedMS: elapsed, HasElapsed: true},
		}, warnings, nil
	}
	rc := ev.reasonCode()
	return policyOutcome{
		decision: "deny",
		reason:   summarizeFindings(ev.findings),
		findings: ev.findings,

		meta: EventMeta{
			ReasonCode: rc,
			ElapsedMS:  elapsed,
			HasElapsed: true,
		},
	}, warnings, nil
}

// evaluateLocalTaint implements passive local-model ingestion tainting (taint_check).
// Never blocks local work; grounds external egress ONLY on confirmed strong non-tamper evidence.
func (e *Engine) evaluateLocalTaint(harness, sessionID, cwd, toolName, toolStatus string, args map[string]any, text string) bool {
	if !e.Cfg.TaintOnIngestEnabled() || strings.TrimSpace(sessionID) == "" {
		return false
	}
	if _, ok := e.IsSessionEgressGrounded(harness, sessionID); ok {
		e.backfillGroundedNav(harness, sessionID, cwd)
		return true
	}
	var findings []Finding
	if len(args) > 0 {
		var walkPaths func(k string, v any)
		walkPaths = func(k string, v any) {
			lk := strings.ToLower(k)
			switch x := v.(type) {
			case string:
				switch lk {
				case "path", "paths", "file_path", "filepath", "targetfile", "target_file",
					"absolute_path", "absolutepath", "filename", "file", "files":
					if !isURLString(x) {
						if resolved := resolveHookPath(cwd, x); resolved != "" {
							findings = append(findings, e.ScanPathOnly(cwd, resolved, "", ProfileCloudSession)...)
						}
					}
				}
			case []any:
				for _, it := range x {
					walkPaths(k, it)
				}
			case map[string]any:
				for sk, sv := range x {
					walkPaths(sk, sv)
				}
			}
		}
		readCompleted := isReadStyleTool(toolName) &&
			strings.EqualFold(strings.TrimSpace(toolStatus), "completed") &&
			strings.TrimSpace(text) != ""
		if readCompleted {
			for k, v := range args {
				walkPaths(k, v)
			}
		} else if strings.TrimSpace(toolName) == "" && strings.TrimSpace(toolStatus) == "" {
			// Explicit prompt attachments (e.g., OpenCode prompt.files) carry no tool_name or tool_status.
			if files, ok := args["files"]; ok {
				walkPaths("files", files)
			}
		}
	}
	if strings.TrimSpace(text) != "" {
		harnessTag := strings.ToLower(strings.ReplaceAll(harness, " ", "-"))
		ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
		defer cancel()
		if scanned, err := e.scanTextWithEmbeddedImages(ctx, text, cwd, harnessTag+":taint", true, ScanOptions{
			Profile:  ProfileCloudSession,
			RepoRoot: cwd,
		}); err == nil {
			findings = append(findings, scanned...)
		}
	}
	ev := classifyEvidence(findings, false)
	if len(ev.lockFindings) == 0 {
		return false
	}
	e.GroundSessionEgressDetailed(harness, sessionID, "taint_ingest", toolName, summarizeRuleList(ev.lockFindings), cwd)
	return true
}

type toolEnforceOpts struct {
	harness       string
	event         string
	sessionID     string
	cwd           string
	toolName      string
	args          map[string]any
	forceOutbound bool
	auditOnly     bool
	askOnIncomp   bool
	denyDecision  string
	appendGround  bool
}

func (e *Engine) checkPreGrounded(opts toolEnforceOpts, outbound bool) (policyOutcome, bool) {
	if !outbound || opts.auditOnly {
		return policyOutcome{}, false
	}
	rec, ok := e.IsSessionEgressGrounded(opts.harness, opts.sessionID)
	if !ok {
		return policyOutcome{}, false
	}
	e.backfillGroundedNav(opts.harness, opts.sessionID, opts.cwd)
	e.RecordAndNotifyDetailed(opts.harness, opts.event, "grounded", opts.cwd, opts.toolName, nil, ReasonSessionGrounded, EventMeta{
		SessionID:  opts.sessionID,
		ReasonCode: ReasonSessionGrounded,
	})
	return policyOutcome{
		decision: "deny",
		reason:   formatGroundedBlockReason(rec),

		grounded: true,
		meta: EventMeta{
			SessionID:  opts.sessionID,
			ReasonCode: ReasonSessionGrounded,
		},
	}, true
}

// Both plugin and CLI adapters use the same operation and session decisions.
func (e *Engine) finalizeToolOutcome(opts toolEnforceOpts, ev evidenceSummary, meta EventMeta, incompleteReason string, outbound bool) policyOutcome {
	meta.SessionID = opts.sessionID
	out := policyOutcome{decision: "allow", meta: meta}
	if ev.tier == evidenceNone {
		return out
	}
	if ev.tier == evidenceIncomplete {
		out.reason = incompleteReason
		if opts.askOnIncomp {
			out.decision = "force_ask"
			return out
		}
		out.decision = "incomplete"
		if out.meta.ReasonCode == "" {
			out.meta.ReasonCode = "media.incomplete"
		}
	} else {
		out.decision = "deny"
		out.meta.ReasonCode = ev.reasonCode()
		out.findings = ev.findings
		out.reason = summarizeFindings(ev.findings)
		if outbound && len(ev.lockFindings) > 0 && e.Cfg.GroundOnTripwireEnabled() && strings.TrimSpace(opts.sessionID) != "" {
			e.GroundSessionEgressDetailed(opts.harness, opts.sessionID, "tripwire", opts.toolName, summarizeRuleList(ev.lockFindings), opts.cwd)
			out.grounded = true
			if opts.appendGround {
				out.reason += fmt.Sprintf(" — outbound egress for this session is now grounded (start a new session or run `egress-guard unlock %s`).", strings.TrimSpace(opts.sessionID))
			}
		}
	}
	record := e.RecordAndNotifyDetailed
	if opts.auditOnly {
		record = e.RecordAuditEvent
	}
	record(opts.harness, opts.event, opts.denyDecision, opts.cwd, opts.toolName, out.findings, out.meta.ReasonCode, out.meta)
	return out
}

// For a compound shell command only the network stage and its inputs
// support grounding. An unrelated local denial can still stop the command.
func (e *Engine) enforceToolOperation(opts toolEnforceOpts) policyOutcome {
	outbound := !opts.auditOnly && (opts.forceOutbound || isToolInvocationOutboundNetwork(opts.toolName, opts.args))
	if out, blocked := e.checkPreGrounded(opts, outbound); blocked {
		return out
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
	defer cancel()
	dedup := newMediaDedupCache()
	var netEv evidenceSummary
	var netReason string
	var netMeta EventMeta
	if cmd, isShell := extractShellCommandFromArgs(opts.toolName, opts.args); outbound && isShell && !opts.forceOutbound {
		dec, reason, findings, meta := e.inspectShellNetworkEgressWithContextDetailed(ctx, opts.cwd, cmd, dedup)
		netEv = classifyEvidence(findings, dec == "incomplete")
		if len(netEv.lockFindings) > 0 {
			return e.finalizeToolOutcome(opts, netEv, meta, reason, true)
		}
		netReason, netMeta = reason, meta
		outbound = false
	}
	dec, reason, findings, meta := e.inspectToolInvocationWithContextDetailed(ctx, opts.cwd, opts.toolName, opts.args, dedup, outbound)
	ev := classifyEvidence(findings, dec == "incomplete")
	if netEv.tier > ev.tier {
		ev, meta, reason = netEv, netMeta, netReason
	}
	meta.ElapsedMS = time.Since(start).Milliseconds()
	return e.finalizeToolOutcome(opts, ev, meta, reason, outbound)
}

func (e *Engine) enforceShellEgressOperation(opts toolEnforceOpts, cmd string) policyOutcome {
	outbound := shellCommandHasOutboundNetwork(cmd)
	if out, blocked := e.checkPreGrounded(opts, outbound); blocked {
		return out
	}
	dec, reason, findings, meta := e.inspectShellNetworkEgressDetailed(opts.cwd, cmd)
	return e.finalizeToolOutcome(opts, classifyEvidence(findings, dec == "incomplete"), meta, reason, outbound)
}
