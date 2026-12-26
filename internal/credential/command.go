package credential

import (
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
)

const MaxCommand = 64 << 10

// Apply the operator's policy on both sides of the disclosure socket.
func CommandArgs(mode string, args []string) []string {
	if len(args) == 0 {
		return nil
	}
	switch mode {
	case "executable":
		return []string{filepath.Base(args[0])}
	case "redacted":
		return args
	default:
		return nil
	}
}

// Track matches in the original bytes, so overlapping credentials cannot
// expose each other's suffixes and replacements are never rescanned.
func matches(arg string, patterns []string, mark func(int, int)) bool {
	found := false
	search := func(text string, offsets []int) {
		for _, p := range patterns {
			for pos := 0; pos <= len(text)-len(p); {
				i := strings.Index(text[pos:], p)
				if i < 0 {
					break
				}
				i += pos
				found = true
				if mark == nil {
					return
				}
				if offsets == nil {
					mark(i, i+len(p))
				} else {
					mark(offsets[i], offsets[i+len(p)])
				}
				pos = i + 1
			}
		}
	}
	search(arg, nil)
	if !strings.ContainsAny(arg, "%+") || found && mark == nil {
		return found
	}
	// Query strings treat '+' as a space; path components do not. Keep a
	// byte offset map to mask only the match, not the surrounding URL.
	// Decode valid escapes individually: an unrelated printf %s elsewhere
	// in the same shell argument must not disable URL matching.
	offsets := make([]int, 0, len(arg)+1)
	decoded := make([]byte, 0, len(arg))
	defer func() { clear(decoded) }()
	for i := 0; i < len(arg); i++ {
		offsets = append(offsets, i)
		if arg[i] == '%' && i+3 <= len(arg) {
			var b [1]byte
			if _, err := hex.Decode(b[:], []byte(arg[i+1:i+3])); err == nil {
				decoded = append(decoded, b[0])
				i += 2
				continue
			}
		}
		decoded = append(decoded, arg[i])
	}
	offsets = append(offsets, len(arg))
	if len(decoded) != len(arg) {
		search(string(decoded), offsets)
	}
	if strings.Contains(arg, "+") {
		for i := range decoded {
			if arg[offsets[i]] == '+' {
				decoded[i] = ' '
			}
		}
		search(string(decoded), offsets)
	}
	return found
}

func patterns(value []byte) []string {
	if len(value) == 0 {
		return nil
	}
	list := []string{string(value)}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		s := enc.EncodeToString(value)
		list = append(list, s, strings.TrimRight(s, "="))
	}
	return list
}

func InCommand(args []string, value []byte) bool {
	p := patterns(value)
	for _, arg := range args {
		if matches(arg, p, nil) {
			return true
		}
	}
	return false
}

// Command is a display string, not an instruction to pass to a shell.
func Command(args []string, values map[string][]byte) string {
	if len(args) == 0 {
		return ""
	}
	var all []string
	for _, value := range values {
		all = append(all, patterns(value)...)
	}
	var result strings.Builder
	for i, arg := range args {
		if len(arg) > MaxCommand || result.Len() > MaxCommand {
			return "[command too large]"
		}
		ends := make([]int, len(arg))
		if matches(arg, all, func(a, b int) { ends[a] = max(ends[a], b) }) {
			var out strings.Builder
			end := 0
			for j, stop := range ends {
				if j >= end && stop > j {
					out.WriteString("[redacted]")
				}
				end = max(end, stop)
				if j >= end {
					out.WriteByte(arg[j])
				}
			}
			arg = out.String()
		}
		if i != 0 {
			result.WriteByte(' ')
		}
		if arg == "" || strings.IndexFunc(arg, func(r rune) bool { return r <= ' ' || r > 126 || r == '"' || r == '\\' }) >= 0 {
			arg = strconv.QuoteToASCII(arg)
		}
		result.WriteString(arg)
	}
	if result.Len() > MaxCommand {
		return "[command too large]"
	}
	return result.String()
}
