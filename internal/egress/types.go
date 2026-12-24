package egress

// Version identifies this scanner build for scan-cache invalidation.
const Version = "0.5.0"

// Exit codes distinguish clean, blocked, and incomplete/error outcomes visibly.
const (
	ExitClean      = 0
	ExitBlocked    = 10
	ExitIncomplete = 20
)

// Profile selects the enforcement policy for a given egress channel.
type Profile string

const (
	ProfileCloudSession Profile = "cloud-session"
	ProfileGitPrivate   Profile = "git-private"
	ProfilePublicStrict Profile = "public-strict"
)

// ValidProfile returns true for recognized profiles.
func ValidProfile(p Profile) bool {
	switch p {
	case ProfileCloudSession, ProfileGitPrivate, ProfilePublicStrict:
		return true
	default:
		return false
	}
}

// Action is the enforcement outcome for an individual finding.
type Action string

const (
	ActionBlock  Action = "block"
	ActionWarn   Action = "warn"
	ActionReview Action = "review"
)

// Finding is a strictly redacted detection result. Raw matched secret values are
// never stored in serialized fields.
type Finding struct {
	RuleID      string  `json:"rule_id"`
	Category    string  `json:"category"`
	Description string  `json:"description"`
	Action      Action  `json:"action"`
	Profile     Profile `json:"profile"`
	Location    string  `json:"location,omitempty"`
	Line        int     `json:"line,omitempty"`
	Commit      string  `json:"commit,omitempty"`
	Fingerprint string  `json:"fingerprint"`
	Redacted    string  `json:"redacted"`
	Advisory    bool    `json:"advisory,omitempty"`
	Source      string  `json:"source,omitempty"`
	ambiguous   bool
}

// Structured fixed-vocabulary reason codes for incomplete scans and policy blocks.
const (
	ReasonPolicyBlock           = "policy.block"
	ReasonPolicyAmbiguous       = "policy.ambiguous"
	ReasonShellGlobUnresolved   = "shell.glob_unresolved"
	ReasonSessionGrounded       = "session.egress-grounded"
	ReasonSessionQuarantined    = "session.quarantined"
	ReasonHookDeadlineExceeded  = "hook.deadline_exceeded"
	ReasonContainerSizeCap      = "container.size_cap"
	ReasonContainerReadError    = "container.read_error"
	ReasonArchiveExpansionCap   = "archive.expansion_cap"
	ReasonArchiveMemberCap      = "archive.member_cap"
	ReasonArchiveDepthCap       = "archive.depth_cap"
	ReasonArchiveEncrypted      = "archive.encrypted"
	ReasonArchiveUnreadable     = "archive.unreadable"
	ReasonPDFSuspectedEncrypted = "pdf.suspected_encrypted"
	ReasonPDFToTextMissing      = "pdf.pdftotext_missing"
	ReasonPDFExtractTimeout     = "pdf.extract_timeout"
	ReasonPDFExtractFailed      = "pdf.extract_failed"
	ReasonPDFNoTextLayer        = "pdf.no_text_layer"
	ReasonPDFOCRCapped          = "pdf.ocr_capped"
	ReasonPDFRenderFailed       = "pdf.render_failed"
	ReasonMediaHelperUnavail    = "media.helper_unavailable"
	ReasonMediaExtractFailed    = "media.extract_failed"
	ReasonMediaPartialExtract   = "media.partial_extract"
	ReasonMediaImageBudget      = "media.image_budget"
	ReasonUploadSizeCap         = "upload.size_cap"
	ReasonUploadReadError       = "upload.read_error"
	ReasonUploadDeadline        = "upload.deadline_exceeded"
	ReasonUploadExtractFailed   = "upload.extract_failed"
)

// ContentResult represents the composable outcome of scanning a buffer, file, or container.
// Expected coverage limits (encrypted archive/PDF, extraction caps, unavailable pdftotext)
// populate Incomplete, ReasonCode, and Warnings rather than returning operational errors.
type ContentResult struct {
	Findings      []Finding
	Warnings      []string
	Incomplete    bool
	ReasonCode    string
	Suppressed    bool
	ContainsPDF   bool
	ContainsMedia bool
}

const (
	maxAggFindings = 512
	maxAggWarnings = 64
)

// Merge folds a child scan outcome into r while keeping findings/warnings bounded.
func (r *ContentResult) Merge(other ContentResult) {
	if other.Incomplete {
		r.Incomplete = true
		if r.ReasonCode == "" && other.ReasonCode != "" {
			r.ReasonCode = other.ReasonCode
		}
	}
	if other.Suppressed {
		r.Suppressed = true
	}
	if other.ContainsPDF {
		r.ContainsPDF = true
	}
	if other.ContainsMedia {
		r.ContainsMedia = true
	}
	omittedBlock := false
	omittedAny := false
	for _, f := range other.Findings {
		if len(r.Findings) >= maxAggFindings {
			omittedAny = true
			if f.Action == ActionBlock && !f.Advisory {
				omittedBlock = true
			}
			continue
		}
		r.Findings = append(r.Findings, f)
	}
	if omittedBlock {
		r.Incomplete = true
	}
	if omittedAny {
		other.Warnings = append(other.Warnings, "finding output capped at 512 entries; additional findings omitted")
	}
	for _, w := range other.Warnings {
		if len(r.Warnings) >= maxAggWarnings {
			break
		}
		dup := false
		for _, existing := range r.Warnings {
			if existing == w {
				dup = true
				break
			}
		}
		if !dup {
			r.Warnings = append(r.Warnings, w)
		}
	}
}

// ScanResult aggregates all findings and operational coverage warnings.
type ScanResult struct {
	Profile     Profile   `json:"profile"`
	Clean       bool      `json:"clean"`
	Blocked     bool      `json:"blocked"`
	Incomplete  bool      `json:"incomplete,omitempty"`
	Findings    []Finding `json:"findings,omitempty"`
	Warnings    []string  `json:"warnings,omitempty"`
	Scanned     int       `json:"scanned_items"`
	AdvisoryRan bool      `json:"advisory_ran,omitempty"`
}

// ExitCode returns the canonical CLI exit code for this scan result.
func (r *ScanResult) ExitCode() int {
	if r.Incomplete {
		return ExitIncomplete
	}
	if r.Blocked {
		return ExitBlocked
	}
	return ExitClean
}

// Finalize computes Clean and Blocked booleans from Findings.
func (r *ScanResult) Finalize() {
	r.Blocked = false
	for _, f := range r.Findings {
		if f.Action == ActionBlock && !f.Advisory {
			r.Blocked = true
			break
		}
	}
	r.Clean = !r.Blocked && !r.Incomplete && len(r.Findings) == 0
}
