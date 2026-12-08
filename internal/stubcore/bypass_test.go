package stubcore

import (
	"testing"

	"github.com/jorgegayoso/odns/internal/dnsmsg"
)

func TestBypass(t *testing.T) {
	zone := dnsmsg.MustName("odns.jorgegayoso.com")
	suffixes := []dnsmsg.Name{dnsmsg.MustName("local"), dnsmsg.MustName("lan"), dnsmsg.MustName("home.arpa")}
	cases := map[string]bool{
		"printer":                    true,
		"nas.local":                  true,
		"router.LAN":                 true,
		"x.home.arpa":                true,
		"_keys.odns.jorgegayoso.com": true,
		"1.1.168.192.in-addr.arpa":   true,
		"5.0.20.172.in-addr.arpa":    true,
		"5.0.32.172.in-addr.arpa":    false,
		"8.8.8.8.in-addr.arpa":       false,
		"1.0.0.0.d.f.ip6.arpa":       true,
		"1.0.0.0.0.8.e.f.ip6.arpa":   true,
		"1.0.0.0.0.0.6.2.ip6.arpa":   false,
		"www.example.com":            false,
		"jorgegayoso.com":            false,
	}
	for name, want := range cases {
		if got := bypassed(dnsmsg.MustName(name), zone, suffixes); got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}
