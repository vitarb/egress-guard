package egress

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed assets/egress_media.py
var embeddedMediaHelperPy []byte

//go:embed assets/requirements-media.txt
var embeddedMediaRequirements []byte

// EmbeddedMediaAssets returns the embedded helper script and requirements manifest so
// `egress-guard setup-media` works after `go install` without a repository clone.
func EmbeddedMediaAssets() (script []byte, requirements []byte) {
	return embeddedMediaHelperPy, embeddedMediaRequirements
}

// WriteEmbeddedMediaAssets materializes the embedded helper script and requirements file
// into targetDir atomically with safe permissions.
func WriteEmbeddedMediaAssets(targetDir string) (scriptPath string, reqPath string, err error) {
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create media asset dir %s: %w", targetDir, err)
	}
	scriptPath = filepath.Join(targetDir, "egress_media.py")
	reqPath = filepath.Join(targetDir, "requirements-media.txt")
	if err := os.WriteFile(scriptPath, embeddedMediaHelperPy, 0o755); err != nil {
		return "", "", fmt.Errorf("write %s: %w", scriptPath, err)
	}
	if err := os.WriteFile(reqPath, embeddedMediaRequirements, 0o644); err != nil {
		return "", "", fmt.Errorf("write %s: %w", reqPath, err)
	}
	return scriptPath, reqPath, nil
}

// MergePolicyMediaKeys idempotently appends missing media_* configuration keys to policyPath
// while preserving all existing operator customizations.
func MergePolicyMediaKeys(policyPath string, kv map[string]string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(policyPath), 0o700); err != nil {
		return false, err
	}
	existing := ""
	if b, err := os.ReadFile(policyPath); err == nil {
		existing = string(b)
	} else if !os.IsNotExist(err) {
		return false, err
	}

	hasKey := func(k string) bool {
		for _, ln := range strings.Split(existing, "\n") {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "#") || t == "" {
				continue
			}
			if strings.HasPrefix(t, k+" ") || strings.HasPrefix(t, k+"=") {
				return true
			}
		}
		return false
	}

	order := []string{"media_socket", "media_python", "media_script", "media_model_dir"}
	var toAdd []string
	for _, k := range order {
		v := strings.TrimSpace(kv[k])
		if v == "" || hasKey(k) {
			continue
		}
		toAdd = append(toAdd, fmt.Sprintf("%s = %q", k, v))
	}
	if len(toAdd) == 0 {
		return false, nil
	}

	var b strings.Builder
	b.WriteString(existing)
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		b.WriteByte('\n')
	}
	if existing != "" {
		b.WriteByte('\n')
	}
	b.WriteString("# Offline CPU media OCR + barcode helper (added by `egress-guard setup-media`).\n")
	for _, ln := range toAdd {
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	tmp := fmt.Sprintf("%s.tmp.%d", policyPath, os.Getpid())
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, policyPath); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}
