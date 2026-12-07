package email

import (
	"slices"
	"testing"
)

func TestAtDomain(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		address string
		domain  string
		expect  bool
	}{
		{name: "at the domain", address: "ops@example.com", domain: "example.com", expect: true},
		{
			// A party registers contacts at a subdomain freely, and they are still the party's.
			name:    "at a subdomain",
			address: "noc@ops.example.com",
			domain:  "example.com",
			expect:  true,
		},
		{
			// The case a bare suffix match would get wrong, and the reason this is a function rather
			// than a HasSuffix at each call site: it ends with the domain and belongs to somebody
			// else entirely.
			name:    "a domain that merely ends the same way",
			address: "ops@notexample.test",
			domain:  "example.test",
			expect:  false,
		},
		{name: "another domain", address: "ops@example.net", domain: "example.com", expect: false},
		{name: "the domain as a prefix", address: "ops@example.com.evil.test", domain: "example.com", expect: false},
		{name: "case and space", address: "  OPS@Example.COM ", domain: " Example.com ", expect: true},
		// A domain is written with a trailing dot as readily as without, and they are the same name.
		{name: "a rooted domain", address: "ops@example.com", domain: "example.com.", expect: true},
		{name: "a rooted address", address: "ops@example.com.", domain: "example.com", expect: true},
		{
			// The local part may itself hold an at sign when quoted, so the host is what follows the
			// last one rather than the first.
			name:    "an at sign in the local part",
			address: `"weird@local"@example.com`,
			domain:  "example.com",
			expect:  true,
		},
		{name: "not an address", address: "example.com", domain: "example.com", expect: false},
		{name: "nothing after the at", address: "ops@", domain: "example.com", expect: false},
		{name: "an empty address", address: "", domain: "example.com", expect: false},
		{name: "an empty domain", address: "ops@example.com", domain: "", expect: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := AtDomain(testCase.address, testCase.domain); got != testCase.expect {
				t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expect, got)
			}
		})
	}
}

func TestDomain(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		address string
		expect  string
	}{
		{name: "an address", address: "abuse@example.com", expect: "example.com"},
		{name: "case and space", address: "  Abuse@Example.COM ", expect: "example.com"},
		{name: "a rooted address", address: "abuse@example.com.", expect: "example.com"},
		{name: "an at sign in the local part", address: `"weird@local"@example.org`, expect: "example.org"},
		{name: "not an address", address: "example.com", expect: ""},
		{name: "nothing after the at", address: "abuse@", expect: ""},
		{name: "empty", address: "", expect: ""},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := Domain(testCase.address); got != testCase.expect {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expect, got)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		text   string
		expect []string
	}{
		{
			// The case that asked for this: a registry's description naming the abuse address in a
			// sentence, beside the field that names another.
			name:   "an address in a sentence",
			text:   "Please report improper use to abuse@example.com",
			expect: []string{"abuse@example.com"},
		},
		{name: "a field holding only an address", text: "abuse@example.net", expect: []string{"abuse@example.net"}},
		{
			name:   "the full stop ending the sentence",
			text:   "Write to noc@example.org.",
			expect: []string{"noc@example.org"},
		},
		{name: "a mailto", text: "mailto:abuse@example.com", expect: []string{"abuse@example.com"}},
		{name: "angle brackets", text: "Abuse Desk <abuse@example.com>", expect: []string{"abuse@example.com"}},
		{name: "parentheses", text: "(abuse@example.com)", expect: []string{"abuse@example.com"}},
		{name: "a comma between two", text: "abuse@example.com, noc@example.net", expect: []string{"abuse@example.com", "noc@example.net"}},
		{name: "upper case", text: "ABUSE@EXAMPLE.COM", expect: []string{"abuse@example.com"}},
		{name: "each once", text: "abuse@example.com or Abuse@example.com", expect: []string{"abuse@example.com"}},
		{name: "a subdomain", text: "noc@ops.example.com", expect: []string{"noc@ops.example.com"}},
		{name: "a plus and a dot", text: "first.last+tag@example.com", expect: []string{"first.last+tag@example.com"}},
		{name: "an underscore and a hyphen", text: "noc_team-1@example-group.test", expect: []string{"noc_team-1@example-group.test"}},
		{name: "a punycode top-level domain", text: "info@example.xn--p1ai", expect: []string{"info@example.xn--p1ai"}},
		{name: "a punycode top-level domain in capitals", text: "INFO@EXAMPLE.XN--P1AI", expect: []string{"info@example.xn--p1ai"}},
		{
			name:   "dots taken in from the punctuation before it",
			text:   "(...abuse@example.com)",
			expect: []string{"abuse@example.com"},
		},
		{name: "spelled out", text: "abuse at example dot com", expect: nil},
		{name: "no domain", text: "abuse@localhost", expect: nil},
		{name: "a bare at sign", text: "meet @ noon", expect: nil},
		{name: "a handle", text: "@example", expect: nil},
		{name: "nothing", text: "", expect: nil},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := Extract(testCase.text); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expect, got)
			}
		})
	}
}
