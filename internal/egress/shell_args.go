package egress

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

type keyGenOutputKind uint8

const (
	keyGenNone keyGenOutputKind = iota
	keyGenPrivateOutput
	keyGenPublicOutput
)

// Retain original indexes for archive member selection and the distinction
// between a shell expansion and a pattern interpreted by a search tool.
type shellOperand struct {
	raw          string
	argIndex     int
	expand       bool
	pathOnly     bool
	keyGenOutput keyGenOutputKind
}

func staticPattern(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[") {
				return false
			}
		case *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, sub := range p.Parts {
				if _, ok := sub.(*syntax.Lit); !ok {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

type searchValue uint8

const (
	noValue searchValue = iota
	skipValue
	expression
	patternFile
	ignoreFile
	fileFilter
)

// Only consume a following word for an option that takes a value in this
// command. For example, -r is recursive in grep and replacement text in rg.
func searchOption(cmd, flag string) searchValue {
	switch flag {
	case "-e", "--regexp":
		return expression
	case "-f", "--file":
		return patternFile
	case "-A", "--after-context", "-B", "--before-context", "-C", "--context", "-m", "--max-count":
		return skipValue
	}
	switch cmd {
	case "rg":
		switch flag {
		case "-g", "--glob", "--iglob":
			return fileFilter
		case "--ignore-file":
			return ignoreFile
		case "-r", "--replace", "-t", "--type", "-T", "--type-not", "--type-add", "--type-clear",
			"-j", "--threads", "-M", "--max-columns", "--max-filesize", "-d", "--max-depth",
			"-E", "--encoding", "--engine", "--color", "--colors", "--sort", "--sortr", "--pre", "--pre-glob",
			"--field-match-separator", "--field-context-separator", "--context-separator", "--path-separator":
			return skipValue
		}
	case "grep", "egrep", "fgrep":
		switch flag {
		case "--include":
			return fileFilter
		case "--exclude-from":
			return ignoreFile
		case "-d", "--directories", "-D", "--devices", "--label", "--binary-files", "--exclude", "--exclude-dir", "--group-separator":
			return skipValue
		}
	case "ag", "ack":
		if flag == "-G" {
			return fileFilter
		}
	}
	return noValue
}

// Consume a single option value, whether attached (--glob=..., -ng...)
// or separate. Leave the first positional word for the search expression
// unless a pattern or --files mode has already been supplied.
func searchOperands(cmd string, args []string, words []*syntax.Word, start int) []shellOperand {
	var out []shellOperand
	positionalPattern := -1
	hasPattern, endFlags := false, false
	for i := start; i < len(args); i++ {
		a := args[i]
		kind := noValue
		if !endFlags && len(a) > 1 && a[0] == '-' {
			if a == "--" {
				endFlags = true
				continue
			}
			if cmd == "rg" && a == "--files" {
				hasPattern = true
				continue
			}
			var attached bool
			if strings.HasPrefix(a, "--") {
				var flag string
				flag, a, attached = strings.Cut(a, "=")
				kind = searchOption(cmd, flag)
			} else {
				for j := 1; j < len(a); j++ {
					kind = searchOption(cmd, "-"+a[j:j+1])
					if kind != noValue {
						a = a[j+1:]
						attached = a != ""
						break
					}
				}
			}
			if kind == noValue {
				continue
			}
			if !attached {
				i++
				if i >= len(args) {
					break
				}
				a = args[i]
			}
			switch kind {
			case expression:
				hasPattern = true
				continue
			case skipValue:
				continue
			case patternFile:
				hasPattern = true
			case fileFilter:
				if staticPattern(words[i]) {
					if cmd == "rg" && strings.HasPrefix(a, "!") {
						continue
					}
					if cmd == "rg" && strings.HasPrefix(a, "**/") {
						ext := a[3:]
						if strings.HasPrefix(ext, "*.") && len(ext) > 2 && !strings.ContainsAny(ext[2:], "/*?[{}\\") {
							// A quoted recursive extension filter is a filename selector, not a shell-expanded path.
							a = ext[1:]
						}
					} else if strings.HasPrefix(a, "*.") && !strings.Contains(a, "/") {
						// A quoted extension is a file type, not a shell-expanded operand.
						a = strings.TrimRight(a[1:], "*?")
					}
				}
			}
		} else if positionalPattern < 0 {
			positionalPattern = len(out)
		}
		expand := words[i].Lit() == a || (kind == fileFilter && strings.Contains(a, "/") && staticPattern(words[i]))
		out = append(out, shellOperand{raw: a, argIndex: i, expand: expand, pathOnly: kind != noValue})
	}
	if !hasPattern && positionalPattern >= 0 {
		out = slices.Delete(out, positionalPattern, positionalPattern+1)
	}
	return out
}

func findInvokesCommand(args []string) bool {
	return slices.ContainsFunc(args, func(s string) bool {
		switch s {
		case "-exec", "-execdir", "-ok", "-okdir", "-delete":
			return true
		}
		return false
	})
}

func gitSubcommand(args []string) (string, int) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return a, i
		}
		switch a {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env":
			i++
		}
	}
	return "", -1
}

func isGitCheckIgnore(args []string) bool {
	sub, idx := gitSubcommand(args)
	if sub != "check-ignore" {
		return false
	}
	for _, a := range args[:idx] {
		if strings.HasPrefix(a, "-c") || a == "--config-env" || strings.HasPrefix(a, "--config-env=") {
			return false
		}
	}
	return true
}

// keyGenOutputOperands marks write-only output file indices for key/certificate
// generation commands (e.g. `openssl req -newkey ... -keyout <path> -out <path>`).
// Input flags (-in, -key, -inkey, -CAkey, -config, etc.) are never marked so
// reading existing key material remains blocked.
func keyGenOutputOperands(cmd string, args []string) map[int]keyGenOutputKind {
	switch cmd {
	case "openssl":
		if len(args) < 2 {
			return nil
		}
		sub := args[0]
		switch sub {
		case "req":
			if !slices.Contains(args[1:], "-newkey") {
				return nil
			}
			var out map[int]keyGenOutputKind
			for i := 1; i < len(args)-1; i++ {
				switch args[i] {
				case "-keyout":
					if out == nil {
						out = make(map[int]keyGenOutputKind)
					}
					out[i+1] = keyGenPrivateOutput
					i++
				case "-out":
					if out == nil {
						out = make(map[int]keyGenOutputKind)
					}
					out[i+1] = keyGenPublicOutput
					i++
				}
			}
			return out
		case "genrsa", "genpkey":
			var out map[int]keyGenOutputKind
			for i := 1; i < len(args)-1; i++ {
				if args[i] == "-out" {
					if out == nil {
						out = make(map[int]keyGenOutputKind)
					}
					out[i+1] = keyGenPrivateOutput
					i++
				}
			}
			return out
		case "ecparam":
			if !slices.Contains(args[1:], "-genkey") {
				return nil
			}
			var out map[int]keyGenOutputKind
			for i := 1; i < len(args)-1; i++ {
				if args[i] == "-out" {
					if out == nil {
						out = make(map[int]keyGenOutputKind)
					}
					out[i+1] = keyGenPrivateOutput
					i++
				}
			}
			return out
		}
	case "ssh-keygen":
		// Only allow -f <path> in pure key-generation mode; any read/export/query/edit flag disqualifies it.
		fileIdx := -1
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if a == "-f" {
				if i+1 < len(args) {
					fileIdx = i + 1
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				for j := 1; j < len(a); j++ {
					switch a[j] {
					case 'y', 'e', 'l', 'p', 'B', 'F', 'H', 'R', 'L', 'K', 'i', 's', 'Q', 'Y', 'c', 'E', 'G', 'T', 'M', 'A', 'k', 'r':
						return nil
					}
				}
			}
		}
		if fileIdx >= 0 {
			return map[int]keyGenOutputKind{fileIdx: keyGenPrivateOutput}
		}
	case "mkcert":
		var out map[int]keyGenOutputKind
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "-key-file":
				if out == nil {
					out = make(map[int]keyGenOutputKind)
				}
				out[i+1] = keyGenPrivateOutput
				i++
			case "-cert-file":
				if out == nil {
					out = make(map[int]keyGenOutputKind)
				}
				out[i+1] = keyGenPublicOutput
				i++
			}
		}
		return out
	}
	return nil
}

func shellOperands(cmd string, args []string, words []*syntax.Word, pipedToXargs bool) []shellOperand {
	switch cmd {
	case "rg", "grep", "egrep", "fgrep", "ag", "ack":
		return searchOperands(cmd, args, words, 0)
	case "git":
		if sub, idx := gitSubcommand(args); sub == "grep" {
			return searchOperands("git-grep", args, words, idx+1)
		}
	case "echo", "printf":
		if !pipedToXargs {
			return nil
		}
	}
	namesOnly := cmd == "find" && !pipedToXargs && !findInvokesCommand(args)
	keyGenOutputs := keyGenOutputOperands(cmd, args)
	var out []shellOperand
	endFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if cmd == "printf" && i == 0 && len(args) > 1 && strings.Contains(a, "%") {
			continue
		}
		if kgKind := keyGenOutputs[i]; kgKind != keyGenNone {
			out = append(out, shellOperand{raw: a, argIndex: i, expand: words[i].Lit() == a, keyGenOutput: kgKind})
			continue
		}
		if !endFlags && strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
			if a == "--" {
				endFlags = true
				continue
			}
			switch cmd {
			case "git":
				switch a {
				case "-m", "--message", "--grep", "-S", "-G":
					i++
				}
			case "head", "tail":
				switch a {
				case "-n", "--lines", "-c", "--bytes":
					i++
				}
			case "find":
				switch a {
				case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex":
					if namesOnly && i+1 < len(args) && staticPattern(words[i+1]) {
						i++
					}
				}
			}
			continue
		}
		out = append(out, shellOperand{raw: a, argIndex: i, expand: words[i].Lit() == a})
	}
	return out
}
