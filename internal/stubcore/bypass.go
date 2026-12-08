package stubcore

import (
	"strconv"
	"strings"

	"github.com/jorgegayoso/odns/internal/dnsmsg"
)

// bypassed reports whether a name must not go through ODNS: local names,
// reverse lookups of private ranges, and names under the ODNS zone itself.
func bypassed(n dnsmsg.Name, zone dnsmsg.Name, suffixes []dnsmsg.Name) bool {
	if len(n) <= 1 {
		return true // single-label names
	}
	if n.HasSuffix(zone) {
		return true
	}
	for _, s := range suffixes {
		if n.HasSuffix(s) {
			return true
		}
	}
	return privateReverse(n)
}

func privateReverse(n dnsmsg.Name) bool {
	lower := strings.ToLower(strings.Join(n, "."))
	switch {
	case strings.HasSuffix(lower, ".in-addr.arpa"):
		var oct []int // most significant first
		for i := len(n) - 3; i >= 0; i-- {
			v, err := strconv.Atoi(n[i])
			if err != nil {
				return false
			}
			oct = append(oct, v)
		}
		if len(oct) == 0 {
			return false
		}
		switch oct[0] {
		case 10, 127:
			return true
		case 169:
			return len(oct) > 1 && oct[1] == 254
		case 172:
			return len(oct) > 1 && oct[1] >= 16 && oct[1] <= 31
		case 192:
			return len(oct) > 1 && oct[1] == 168
		}
	case strings.HasSuffix(lower, ".ip6.arpa"):
		var nib []string
		for i := len(n) - 3; i >= 0 && len(nib) < 3; i-- {
			nib = append(nib, strings.ToLower(n[i]))
		}
		if len(nib) < 2 || nib[0] != "f" {
			return false
		}
		if nib[1] == "c" || nib[1] == "d" {
			return true // fc00::/7
		}
		if nib[1] == "e" && len(nib) == 3 {
			return strings.Contains("89ab", nib[2]) // fe80::/10
		}
	}
	return false
}
