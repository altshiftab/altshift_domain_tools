package rdap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/rdap/rdap_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// assignmentJson is the shape of the record that asked for this: a customer's assignment out of a
// provider's allocation, whose abuse contact is the provider's, inherited, and whose description
// names the customer's own abuse address. The abuse contact carries contacts of its own, as RIPE
// renders a role.
const assignmentJson = `{
	"objectClassName": "ip network",
	"handle": "192.0.2.0 - 192.0.2.255",
	"name": "EXAMPLE-CUSTOMER",
	"type": "ASSIGNED PA",
	"startAddress": "192.0.2.0",
	"endAddress": "192.0.2.255",
	"country": "SE",
	"cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
	"remarks": [{"title": "description", "description": [
		"Example Customer AB",
		"",
		"Please report improper use to abuse@example.com"
	]}],
	"notices": [{"title": "Terms and Conditions", "description": ["Write to terms@registry.example.net"]}],
	"entities": [
		{"handle": "EC1-TEST", "roles": ["administrative", "technical"],
		 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Contact"], ["kind", {}, "text", "individual"]]]},
		{"handle": "PROVIDER-MNT", "roles": ["registrant"]},
		{"handle": "PROVIDER-ABUSE", "roles": ["abuse"],
		 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Provider Abuse"], ["kind", {}, "text", "group"],
			["email", {"type": "abuse"}, "text", "abuse@example.net"], ["email", {}, "text", "noc@example.net"]]],
		 "entities": [{"handle": "EC1-TEST", "roles": ["technical"]}, {"handle": "PROVIDER-MNT", "roles": ["registrant"]}]}
	]
}`

// organizationJson is the other shape: ARIN writes the organisation on the network, and the
// addresses only on the contacts under it.
const organizationJson = `{
	"handle": "NET-198-51-100-0-1",
	"name": "EXAMPLE-NET",
	"type": "DIRECT ALLOCATION",
	"startAddress": "198.51.100.0",
	"endAddress": "198.51.100.255",
	"cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 24}],
	"entities": [{
		"handle": "EXAMPLE-ORG", "roles": ["registrant"],
		"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Org"], ["kind", {}, "text", "org"]]],
		"remarks": [{"description": ["Abuse reports go to Mailto:Security@Example.org."]}],
		"entities": [
			{"handle": "ABUSE1-TEST", "roles": ["abuse"],
			 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "abuse@example.org"]]],
			 "entities": [{"handle": "DEEP-TEST", "roles": ["technical"],
				"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "deep@example.invalid"]]]}]},
			{"handle": "TECH1-TEST", "roles": ["technical", "administrative"],
			 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "hostmaster@example.org"]]]}
		]
	}]
}`

// readNetwork decodes a record the way Network does, without a server.
func readNetwork(t *testing.T, body string) *Network {
	t.Helper()

	var response network
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatalf("could not decode the record: %v", err)
	}

	networks, err := response.networks()
	if err != nil {
		t.Fatalf("could not read the networks: %v", err)
	}

	return &Network{
		Handle:   response.Handle,
		Name:     response.Name,
		Status:   response.Type,
		Networks: networks,
		Remarks:  remarkLines(response.Remarks),
		Contacts: contacts(response.Entities),
	}
}

// written renders addresses as "address field handle", which is what a case compares.
func written(addresses []*Address) []string {
	rendered := make([]string, 0, len(addresses))
	for _, item := range addresses {
		handle := ""
		if item.Contact != nil {
			handle = item.Contact.Handle
		}
		rendered = append(rendered, item.Address+" "+string(item.Field)+" "+handle)
	}

	return rendered
}

func TestNetworkAddresses(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		record string
		expect []string
	}{
		{
			// Both addresses, and each from where it was written: the field on the provider's abuse
			// contact, and the customer's own in the description. The registry's terms are a notice
			// rather than a remark, and are not the network's.
			name:   "a field and a description",
			record: assignmentJson,
			expect: []string{
				"abuse@example.net email PROVIDER-ABUSE",
				"noc@example.net email PROVIDER-ABUSE",
				"abuse@example.com remarks ",
			},
		},
		{
			// The addresses a level down, where ARIN keeps them, and free text on a contact as well as
			// on the network. A level further is the contacts of a contact's contacts, and is not
			// followed.
			name:   "contacts under the organisation",
			record: organizationJson,
			expect: []string{
				"abuse@example.org email ABUSE1-TEST",
				"hostmaster@example.org email TECH1-TEST",
				"security@example.org remarks EXAMPLE-ORG",
			},
		},
		{name: "nothing written", record: `{"handle": "EMPTY"}`, expect: []string{}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got := written(readNetwork(t, testCase.record).Addresses())
			if !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expect, got)
			}
		})
	}

	var nothing *Network
	if got := nothing.Addresses(); got != nil {
		t.Errorf("expected no addresses from a nil network, got %v", got)
	}
}

func TestNetworkAddressesPreferTheCard(t *testing.T) {
	t.Parallel()

	// The same address on a card and in the description is reported once, from the card.
	network := &Network{
		Remarks:  []string{"Abuse: abuse@example.com"},
		Contacts: []*Contact{{Handle: "ABUSE-TEST", Roles: []string{"abuse"}, Emails: []string{"Abuse@Example.com"}}},
	}

	got := written(network.Addresses())
	if expect := []string{"abuse@example.com email ABUSE-TEST"}; !slices.Equal(got, expect) {
		t.Errorf("expected %q, got %q", expect, got)
	}
}

func TestContacts(t *testing.T) {
	t.Parallel()

	found := readNetwork(t, assignmentJson).Contacts

	handles := make([]string, 0, len(found))
	for _, contact := range found {
		handles = append(handles, contact.Handle)
	}

	// Each party once, though the abuse contact names two of them again beneath it.
	if expect := []string{"EC1-TEST", "PROVIDER-MNT", "PROVIDER-ABUSE"}; !slices.Equal(handles, expect) {
		t.Fatalf("expected the contacts %q, got %q", expect, handles)
	}

	// A party named twice keeps the roles of both.
	if expect := []string{"administrative", "technical"}; !slices.Equal(found[0].Roles, expect) {
		t.Errorf("expected the roles %q, got %q", expect, found[0].Roles)
	}

	if found[0].Name != "Example Contact" || found[0].Kind != "individual" {
		t.Errorf("expected the card to be read, got %+v", found[0])
	}

	if expect := []string{"abuse@example.net", "noc@example.net"}; !slices.Equal(found[2].Emails, expect) {
		t.Errorf("expected every address on the card, got %q", found[2].Emails)
	}
}

// TestContactsNamedTwice holds what one party mentioned twice on a record keeps. A registry may
// mention a party first as a stub, its handle and roles beneath the organisation it belongs to, and
// give its card only where it lists it in full; or the other way round.
func TestContactsNamedTwice(t *testing.T) {
	t.Parallel()

	const stub = `{"handle": "DESK-TEST", "roles": ["technical"]}`
	const full = `{"handle": "DESK-TEST", "roles": ["abuse"],
		"vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Desk"], ["kind", {}, "text", "Group"],
			["email", {}, "text", "abuse@example.org"]]],
		"remarks": [{"description": ["Escalations to noc@example.org"]}]}`

	testCases := []struct {
		name     string
		entities string
	}{
		{name: "the stub first", entities: stub + ", " + full},
		{name: "the card first", entities: full + ", " + stub},
		// The same card twice adds nothing to it.
		{name: "the card twice", entities: stub + ", " + full + ", " + full},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			found := readNetwork(t, `{"handle": "NET-TEST", "entities": [`+testCase.entities+`]}`).Contacts
			if len(found) != 1 {
				t.Fatalf("%s: expected one party, got %d", testCase.name, len(found))
			}

			contact := found[0]

			if expect := []string{"abuse", "technical"}; !slices.Equal(contact.Roles, expect) {
				t.Errorf("%s: expected the roles of both mentions %q, got %q", testCase.name, expect, contact.Roles)
			}

			if contact.Name != "Example Desk" || contact.Kind != "group" {
				t.Errorf("%s: expected the card read, got %+v", testCase.name, contact)
			}

			if expect := []string{"abuse@example.org"}; !slices.Equal(contact.Emails, expect) {
				t.Errorf("%s: expected the card's address once, got %q", testCase.name, contact.Emails)
			}

			if expect := []string{"Escalations to noc@example.org"}; !slices.Equal(contact.Remarks, expect) {
				t.Errorf("%s: expected the remarks once, got %q", testCase.name, contact.Remarks)
			}
		})
	}
}

func TestNetworkFromTheClientsServer(t *testing.T) {
	t.Parallel()

	var asked atomic.Value

	client := serverClient(t, func(writer http.ResponseWriter, request *http.Request) {
		asked.Store(request.URL.Path + " " + request.Header.Get("Accept"))

		writer.Header().Set("Content-Type", ContentType)
		_, _ = writer.Write([]byte(assignmentJson))
	})

	network, err := client.Network(context.Background(), "192.0.2.0/24")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The slash between the address and the length is a slash, rather than escaped into one segment.
	if got, expect := asked.Load(), "/ip/192.0.2.0/24 "+ContentType; got != expect {
		t.Errorf("expected the request %q, got %q", expect, got)
	}

	if network == nil || network.Name != "EXAMPLE-CUSTOMER" || network.Status != "ASSIGNED PA" ||
		!slices.Equal(network.Networks, []string{"192.0.2.0/24"}) || network.Country != "SE" {
		t.Fatalf("expected the record to be read, got %+v", network)
	}

	if expect := []string{"Example Customer AB", "Please report improper use to abuse@example.com"}; !slices.Equal(network.Remarks, expect) {
		t.Errorf("expected the description without its empty line, got %q", network.Remarks)
	}
}

// registries is a bootstrap list and two registries behind one server: the list names the first for
// a /8 and the second for a /24 inside it, and the second redirects to the first for what it does not
// hold, as the real ones do.
type registries struct {
	server     *httptest.Server
	bootstraps atomic.Int32
	// first is how the list answers the first time it is read: as it should where empty, and
	// otherwise with a failure ("failing") or with no registries in it ("empty").
	first string
	asked []string
}

func newRegistries(t *testing.T, first string) *registries {
	t.Helper()

	data := &registries{first: first}

	data.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.URL.Path == "/ipv4.json":
			if data.bootstraps.Add(1) == 1 {
				switch data.first {
				case "failing":
					writer.WriteHeader(http.StatusServiceUnavailable)

					return
				case "empty":
					_, _ = writer.Write([]byte(`{"services": []}`))

					return
				}
			}

			base := data.server.URL
			_, _ = writer.Write([]byte(`{"services": [
				[["192.0.0.0/8"], ["http://example.invalid/first/", "` + base + `/first/"]],
				[["192.0.2.0/24"], ["` + base + `/second/"]]
			]}`))
		case request.URL.Path == "/second/ip/192.0.2.128/25":
			http.Redirect(writer, request, "/first/ip/192.0.2.128/25", http.StatusSeeOther)
		case strings.HasPrefix(request.URL.Path, "/first/ip/"), strings.HasPrefix(request.URL.Path, "/second/ip/"):
			data.asked = append(data.asked, request.URL.Path)
			if strings.HasSuffix(request.URL.Path, "/192.88.99.0/24") {
				http.NotFound(writer, request)

				return
			}
			_, _ = writer.Write([]byte(assignmentJson))
		default:
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(data.server.Close)

	return data
}

func (data *registries) client(t *testing.T) *Client {
	t.Helper()

	bootstrapUrl, err := url.Parse(data.server.URL + "/ipv4.json")
	if err != nil {
		t.Fatalf("could not parse the bootstrap url: %v", err)
	}

	return NewClient(
		rdap_config.WithIpv4BootstrapUrl(bootstrapUrl),
		rdap_config.WithFetchOptions(fetch_config.WithHttpClient(data.server.Client())),
	)
}

func TestNetworkFromTheBootstrap(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		network string
		asked   string
		found   bool
	}{
		// The most specific prefix the list has, and its HTTPS address over the first it lists.
		{name: "the more specific registry", network: "192.0.2.0/25", asked: "/second/ip/192.0.2.0/25", found: true},
		{name: "the wider registry", network: "192.0.0.0/24", asked: "/first/ip/192.0.0.0/24", found: true},
		// A range wider than the /24 is not that registry's to answer for, whatever it overlaps.
		{name: "wider than a listed prefix", network: "192.0.0.0/22", asked: "/first/ip/192.0.0.0/22", found: true},
		// A registry asked about space another holds redirects, and the redirect is followed.
		{name: "redirected", network: "192.0.2.128/25", asked: "/first/ip/192.0.2.128/25", found: true},
		{name: "a registry with no record", network: "192.88.99.0/24", asked: "/first/ip/192.88.99.0/24", found: false},
		// Space no registry holds is not asked about at all.
		{name: "no registry", network: "10.0.0.0/8", found: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			data := newRegistries(t, "")

			network, err := data.client(t).Network(context.Background(), testCase.network)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if found := network != nil; found != testCase.found {
				t.Errorf("%s: expected found %v, got %+v", testCase.name, testCase.found, network)
			}

			var expectAsked []string
			if testCase.asked != "" {
				expectAsked = []string{testCase.asked}
			}
			if !slices.Equal(data.asked, expectAsked) {
				t.Errorf("%s: expected the requests %q, got %q", testCase.name, expectAsked, data.asked)
			}
		})
	}
}

func TestNetworkBootstrapRead(t *testing.T) {
	t.Parallel()

	// A list that could not be read is not kept, so the next lookup reads it again; one that was read
	// is kept, so the lookup after that does not. A list with no registries in it is a list that could
	// not be read: kept, it would say for good that no registry holds anything.
	testCases := []struct {
		name  string
		first string
	}{
		{name: "a failed read", first: "failing"},
		{name: "an empty list", first: "empty"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			data := newRegistries(t, testCase.first)
			client := data.client(t)

			if _, err := client.Network(context.Background(), "192.0.0.0/24"); err == nil {
				t.Fatalf("%s: expected the first lookup to be an error", testCase.name)
			}

			for range 2 {
				if network, err := client.Network(context.Background(), "192.0.0.0/24"); err != nil || network == nil {
					t.Fatalf("%s: expected the second read to answer, got %v, %v", testCase.name, network, err)
				}
			}

			if got := data.bootstraps.Load(); got != 2 {
				t.Errorf("%s: expected the list read twice, got %d", testCase.name, got)
			}
		})
	}
}

func TestNetworkRefusals(t *testing.T) {
	t.Parallel()

	var client *Client
	if _, err := client.Network(context.Background(), "192.0.2.0/24"); err == nil {
		t.Error("expected a nil client to be an error")
	}

	if _, err := NewClient().Network(context.Background(), " "); err == nil {
		t.Error("expected an empty network to be an error")
	}

	if _, err := NewClient().Network(context.Background(), "not a network"); err == nil {
		t.Error("expected an unreadable network to be an error")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := NewClient().Network(ctx, "192.0.2.0/24"); err == nil {
		t.Error("expected a cancelled context to be an error")
	}
}
