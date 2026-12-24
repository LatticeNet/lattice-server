package names

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// unprintable reports control, format and separator characters: they can move the
// cursor of a terminal, turn the direction of a line or break it.
func unprintable(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }

// label is a text of Cloudflare for people: without such characters, and of at most
// maxText bytes.
func label(text string) string {
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unprintable(r) {
			return -1
		}
		return r
	}, text))
	if len(text) <= maxText {
		return text
	}
	cut := maxText - len("...")
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}

// exactly is a text of Cloudflare that is compared with others, such as a name.
// A replacement character takes the place of each unprintable one: without it, a
// name could turn into another one.
func exactly(text string) string {
	return strings.Map(func(r rune) rune {
		if unprintable(r) {
			return unicode.ReplacementChar
		}
		return r
	}, text)
}

// hostOf is the name of a host as Cloudflare gives it.
func hostOf(text string) string { return exactly(normal(text)) }

// isID reports whether a text can be an id of Cloudflare.
func isID(text string) bool {
	return text != "" && len(text) <= 64 && !strings.ContainsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	})
}
