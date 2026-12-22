package egress

// Version identifies this scanner build for scan-cache invalidation.
const Version = "0.1.0"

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
