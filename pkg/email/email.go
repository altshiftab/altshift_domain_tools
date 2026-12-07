// Package email answers whether a registered address belongs to a domain, and finds the addresses a
// registry wrote.
//
// AtDomain is the predicate the library's trustworthiness rests on. Every registry walk begins with a
// search that is looser than what it is looking for -- a full-text match anywhere in an object, a
// name that merely begins the same way -- and it is what stands between such a match and attributing
// a stranger's address space to a customer. Three registry clients ask it, and they should be asking
// the same question.
//
// Extract is the other direction: from a registry's record to the addresses on it, wherever on it
// they were written. A registry has a field for an address, and the people filling its records in
// write addresses everywhere else too -- "Please report improper use to abuse@example.com" in a
// description is as common as the field itself.
package email

import (
	"regexp"
	"strings"
)

// addressPattern is an address as it is written in running text.
//
// Narrower than what RFC 5322 allows, deliberately. A local part may hold almost anything when quoted,
// but a registry's text is prose, and the characters this leaves out are the ones prose puts around
// an address: a colon (mailto:), a slash (a URL), brackets, quotes. The domain is labels of letters,
// digits and hyphens, ending in a top-level domain that is letters or punycode -- which is also what
// keeps the full stop ending a sentence out of the address it follows.
var addressPattern = regexp.MustCompile(
	`[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:(?i:xn--)[A-Za-z0-9-]{1,59}|[A-Za-z]{2,63})\b`,
)

// Domain is the domain an address is at, in lower case and without a trailing dot, or the empty
// string where the address has none.
//
// The last at sign rather than the first, an address being allowed to hold a quoted local part with
// an at sign in it.
func Domain(address string) string {
	address = strings.ToLower(strings.TrimSpace(address))

	index := strings.LastIndex(address, "@")
	if index < 0 {
		return ""
	}

	return strings.TrimSuffix(address[index+1:], ".")
}

// AtDomain reports whether the address is at the domain or a subdomain of it.
//
// A subdomain counts because a party registers contacts at one freely -- noc@ops.example.com is
// example.com's -- while a suffix match alone would not do: notexample.com ends with example.com
// and belongs to somebody else entirely.
func AtDomain(address string, domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return false
	}

	host := Domain(address)
	if host == "" {
		return false
	}

	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Extract returns the addresses written in the text, in lower case and in the order they first
// appear, each once.
//
// It finds an address wherever it sits in a sentence -- after "mailto:", inside angle brackets,
// before the full stop that ends it -- and a field holding nothing but an address is text like any
// other, so the same call reads both.
//
// Addresses spelled out to defeat harvesters ("abuse at example dot com") are not found. They are
// written that way so that nothing like this finds them, and guessing at them would find "at" and
// "dot" in prose that is not an address at all.
func Extract(text string) []string {
	matches := addressPattern.FindAllString(text, -1)
	if len(matches) == 0 {
		return nil
	}

	found := make([]string, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))

	for _, match := range matches {
		local, domain, ok := strings.Cut(strings.ToLower(match), "@")
		if !ok {
			continue
		}

		// A local part may not begin or end with a dot, and the pattern takes one in from the
		// punctuation before it: "(...abuse@example.com)" is the address of abuse, not of "...abuse".
		local = strings.Trim(local, ".")
		if local == "" {
			continue
		}

		address := local + "@" + domain
		if _, ok := seen[address]; ok {
			continue
		}
		seen[address] = struct{}{}

		found = append(found, address)
	}

	return found
}
