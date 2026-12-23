package winsvc

import "errors"

var ErrNeedsWindows = errors.New("service needs Windows")

const RestrictedSIDType uint32 = 0x00000003

func ValidateArgs(args string) error {
	if args == "" {
		return errors.New("--args is required")
	}
	fields := splitCommand(args)
	if len(fields) == 0 {
		return errors.New("--args is required")
	}
	switch fields[0] {
	case "scan", "neighbors", "interfaces", "bench":
		return nil
	default:
		return errors.New("service args must start with scan, neighbors, interfaces or bench")
	}
}

func splitCommand(s string) []string {
	var out []string
	var word []rune
	quote := rune(0)
	escaped := false
	for _, r := range s {
		if escaped {
			word = append(word, r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				word = append(word, r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' {
			if len(word) > 0 {
				out = append(out, string(word))
				word = nil
			}
			continue
		}
		word = append(word, r)
	}
	if len(word) > 0 {
		out = append(out, string(word))
	}
	return out
}

func ResultName(name, format, timestamp string) string {
	if format != "xml" {
		format = "json"
	}
	return name + "-" + timestamp + "." + format
}
