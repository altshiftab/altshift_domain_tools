//nolint:piilint // The exclusion keys on real mail, registry and carrier domains; the local parts are placeholders.
package related

import (
	"context"
	"net/http"
	"testing"
)

// mailboxRecord carries only addresses that are nobody's domain in particular: a free-mail mailbox, a
// registry's own address, and a carrier's abuse desk.
const mailboxRecord = `{
	"handle": "192.0.2.0 - 192.0.2.255",
	"remarks": [{"description": ["Contact placeholder@gmail.com or placeholder@ripe.net"]}],
	"entities": [
		{"handle": "CARRIER-ABUSE", "roles": ["abuse"],
		 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "placeholder@telia.com"]]]}
	]
}`

func TestNetworkContactsLeavesOutMailboxes(t *testing.T) {
	t.Parallel()

	found, err := rdapFinder(t, http.StatusOK, mailboxRecord).NetworkContacts(context.Background(), "192.0.2.0/24")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(found) != 0 {
		t.Errorf("expected no domains, got %q", reasons(found))
	}
}

func TestMailboxProvider(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		domain string
		expect bool
	}{
		{name: "free mail", domain: "gmail.com", expect: true},
		{name: "case", domain: "Outlook.COM", expect: true},
		{name: "a registry", domain: "ripe.net", expect: true},
		{name: "a party", domain: "example.com", expect: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := mailboxProvider(testCase.domain); got != testCase.expect {
				t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expect, got)
			}
		})
	}
}
