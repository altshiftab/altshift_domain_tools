package related

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/inference"
	"github.com/altshiftab/altshift_domain_tools/pkg/related/related_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/resolver"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/hackertarget"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/hackertarget/hackertarget_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/rdap"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/rdap/rdap_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// assignmentRecord is a provider's assignment to a customer, as RIPE renders one: the abuse contact
// is the provider's, inherited from the allocation, and the customer's own abuse address is in the
// description. A contact remark names a third party's address, and a carrier's abuse desk is on the
// technical contact.
const assignmentRecord = `{
	"handle": "192.0.2.0 - 192.0.2.255",
	"name": "EXAMPLE-CUSTOMER",
	"type": "ASSIGNED PA",
	"cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
	"remarks": [{"description": ["Example Customer AB", "Please report improper use to abuse@example.com"]}],
	"entities": [
		{"handle": "PROVIDER-ABUSE", "roles": ["abuse"],
		 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "abuse@example.net"]]]},
		{"handle": "EC1-TEST", "roles": ["technical", "administrative"],
		 "remarks": [{"description": ["Escalations to noc@ops.example.org"]}],
		 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["email", {}, "text", "noc@example.net"]]]}
	]
}`

// rdapFinder builds a finder whose registry answers every network lookup with the body and status
// given.
func rdapFinder(t *testing.T, status int, body string) *Finder {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasPrefix(request.URL.Path, rdap.NetworkPath+"/") {
			t.Errorf("unexpected request %s", request.URL.Path)
		}

		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return NewFinder(
		related_config.WithRdap(
			rdap.NewClient(
				rdap_config.WithBaseUrl(serverUrl),
				rdap_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client())),
			),
		),
	)
}

// reasons renders each domain as "domain via-steps", one line per inference, which is what a case
// compares.
func reasons(domains []*Domain) []string {
	rendered := make([]string, 0)

	for _, domain := range domains {
		for _, item := range domain.Inferences {
			rendered = append(
				rendered,
				domain.Domain+" "+string(item.Method)+" "+strings.Join(item.Via, " | "),
			)
		}
	}

	return rendered
}

func TestNetworkContacts(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		status int
		body   string
		expect []string
		fails  bool
	}{
		{
			// The provider's address in the field and the customer's in the description, and each
			// domain once with the reasons of every address that led to it.
			name:   "a field and a description",
			status: http.StatusOK,
			body:   assignmentRecord,
			expect: []string{
				"example.com network contact 192.0.2.0/24 | network remarks | abuse@example.com",
				"example.net network contact 192.0.2.0/24 | abuse contact PROVIDER-ABUSE | abuse@example.net",
				"example.net network contact 192.0.2.0/24 | administrative and technical contact EC1-TEST | noc@example.net",
				"example.org network contact 192.0.2.0/24 | remarks on EC1-TEST | noc@ops.example.org",
			},
		},
		{
			// A contact without a handle is named by its name, and one without either is still told
			// apart from the network's own remarks.
			name:   "contacts without a handle",
			status: http.StatusOK,
			body: `{"handle": "NET-TEST", "entities": [
				{"roles": ["abuse"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Desk"],
					["email", {}, "text", "abuse@example.org"]]]},
				{"remarks": [{"description": ["Escalations to noc@example.net"]}]}
			]}`,
			expect: []string{
				"example.net network contact 192.0.2.0/24 | remarks on a contact | noc@example.net",
				"example.org network contact 192.0.2.0/24 | abuse contact Example Desk | abuse@example.org",
			},
		},
		{name: "no record", status: http.StatusNotFound, body: `{}`, expect: []string{}},
		{name: "the registry failing", status: http.StatusInternalServerError, body: `{}`, fails: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			found, err := rdapFinder(t, testCase.status, testCase.body).NetworkContacts(context.Background(), "192.0.2.0/24")
			if testCase.fails {
				if err == nil {
					t.Errorf("%s: expected an error, got %v", testCase.name, reasons(found))
				}

				return
			}

			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if got := reasons(found); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected\n%q\ngot\n%q", testCase.name, testCase.expect, got)
			}

			for _, domain := range found {
				if domain.Confidence() != NetworkContactConfidence || domain.RegisteredDomain != domain.Domain {
					t.Errorf("%s: expected a weak registration, got %+v", testCase.name, domain)
				}
			}
		})
	}
}

// TestNetworkContactsTakesTheFindersOptions holds that the finder's fetch options reach a registry
// client the caller built, as they reach every other source: here, the only client that trusts the
// registry's certificate.
func TestNetworkContactsTakesTheFindersOptions(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(assignmentRecord))
	}))
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	finder := NewFinder(
		related_config.WithRdap(rdap.NewClient(rdap_config.WithBaseUrl(serverUrl))),
		related_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client())),
	)

	found, err := finder.NetworkContacts(t.Context(), "192.0.2.0/24")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(found) == 0 {
		t.Error("expected the record read")
	}
}

func TestNetworkContactsRefusals(t *testing.T) {
	t.Parallel()

	var finder *Finder
	if _, err := finder.NetworkContacts(context.Background(), "192.0.2.0/24"); err == nil {
		t.Error("expected a nil finder to be an error")
	}

	if found, err := NewFinder().NetworkContacts(context.Background(), " "); err != nil || found != nil {
		t.Errorf("expected nothing for no network, got %v, %v", found, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := NewFinder().NetworkContacts(ctx, "192.0.2.0/24"); err == nil {
		t.Error("expected a cancelled context to be an error")
	}
}

// stubPointerResolver answers reverse DNS from a table; an address it does not hold has no name.
type stubPointerResolver map[string][]string

func (stub stubPointerResolver) LookupAddr(_ context.Context, address string) ([]string, error) {
	names, ok := stub[address]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: address, IsNotFound: true}
	}

	return names, nil
}

// errResolverFailed stands in for a resolver that could not answer, as distinct from one saying the
// address has no name.
var errResolverFailed = errors.New("server misbehaving")

// failingPointerResolver answers every reverse DNS question with a failure.
type failingPointerResolver struct{}

func (failingPointerResolver) LookupAddr(_ context.Context, _ string) ([]string, error) {
	return nil, errResolverFailed
}

// reverseIpServer answers the reverse-IP lookup from a table and counts what it was asked. An
// address it does not hold is answered with a failure; quota is the body that says the allowance is
// spent.
type reverseIpServer struct {
	hosts map[string][]string

	lock  sync.Mutex
	asked []string
}

const quota = "API count exceeded - Increase Quota with Membership"

func (data *reverseIpServer) questions() []string {
	data.lock.Lock()
	defer data.lock.Unlock()

	asked := slices.Clone(data.asked)
	slices.Sort(asked)

	return asked
}

func (data *reverseIpServer) finder(t *testing.T, pointers resolver.PointerResolver, options ...related_config.Option) *Finder {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		address := request.URL.Query().Get("q")

		data.lock.Lock()
		data.asked = append(data.asked, address)
		data.lock.Unlock()

		names, known := data.hosts[address]
		if !known {
			writer.WriteHeader(http.StatusInternalServerError)

			return
		}

		_, _ = writer.Write([]byte(strings.Join(names, "\n")))
	}))
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return NewFinder(
		slices.Concat(
			[]related_config.Option{
				related_config.WithHackerTargetApiKey("the-key"),
				related_config.WithHackerTarget(hackertarget.NewClient(hackertarget_config.WithBaseUrl(serverUrl))),
				related_config.WithPointerResolver(pointers),
				related_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client())),
			},
			options,
		)...,
	)
}

func TestReverseNetwork(t *testing.T) {
	t.Parallel()

	crowded := make([]string, 0, DefaultSharedHostingDomainLimit+1)
	for i := range DefaultSharedHostingDomainLimit + 1 {
		crowded = append(crowded, "www."+strings.Repeat("a", i+1)+".net")
	}

	testCases := []struct {
		name     string
		network  string
		pointers stubPointerResolver
		hosts    map[string][]string
		options  []related_config.Option
		expect   []string
		asked    []string
		fails    bool
	}{
		{
			// A network within the budget is asked about whole. A provider's name for an address is
			// left out of both answers, and an address serving too many domains is discarded.
			name:    "every address of a small network",
			network: "192.0.2.0/30",
			pointers: stubPointerResolver{
				"192.0.2.1": {"www.example.com."},
				"192.0.2.2": {"h-192-0-2-2.na.cust.bahnhof.se."},
			},
			hosts: map[string][]string{
				"192.0.2.0": {},
				"192.0.2.1": {"www.example.com", "shop.example.org", "ec2-192-0-2-1.compute-1.amazonaws.com"},
				"192.0.2.2": {"example.net"},
				"192.0.2.3": crowded,
			},
			expect: []string{
				"example.com reverse dns 192.0.2.0/30 | 192.0.2.1",
				"example.com reverse ip 192.0.2.0/30 | 192.0.2.1",
				"example.net reverse ip 192.0.2.0/30 | 192.0.2.2",
				"example.org reverse ip 192.0.2.0/30 | 192.0.2.1",
			},
			asked: []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"},
		},
		{
			// Past the budget, only the named addresses are asked about, and only the first of them.
			// One reason per domain from reverse DNS, however many addresses it names.
			name:    "the named addresses of a larger network",
			network: "192.0.2.0/29",
			pointers: stubPointerResolver{
				"192.0.2.3": {"a.example.net"},
				"192.0.2.5": {"b.example.net"},
				"192.0.2.6": {"c.example.net"},
			},
			hosts: map[string][]string{
				"192.0.2.3": {"example.com"},
				"192.0.2.5": {"example.org"},
			},
			options: []related_config.Option{related_config.WithMaxNetworkAddresses(2)},
			expect: []string{
				"example.com reverse ip 192.0.2.0/29 | 192.0.2.3",
				"example.net reverse dns 192.0.2.0/29 | 192.0.2.3",
				"example.org reverse ip 192.0.2.0/29 | 192.0.2.5",
			},
			asked: []string{"192.0.2.3", "192.0.2.5"},
		},
		{
			// An answer of nothing but blanks is no name, and spends none of the budget.
			name:    "blank names",
			network: "192.0.2.0/29",
			pointers: stubPointerResolver{
				"192.0.2.1": {"."},
				"192.0.2.2": {" ", ""},
				"192.0.2.3": {"a.example.net."},
			},
			hosts:   map[string][]string{"192.0.2.3": {}},
			options: []related_config.Option{related_config.WithMaxNetworkAddresses(2)},
			expect:  []string{"example.net reverse dns 192.0.2.0/29 | 192.0.2.3"},
			asked:   []string{"192.0.2.3"},
		},
		{
			name:     "a network larger than the walk",
			network:  "192.0.2.0/29",
			pointers: stubPointerResolver{"192.0.2.1": {"www.example.com"}},
			options:  []related_config.Option{related_config.WithMaxSweepAddresses(4)},
			expect:   []string{},
			asked:    []string{},
		},
		{
			name:     "an IPv6 network",
			network:  "2001:db8::/126",
			pointers: stubPointerResolver{"2001:db8::1": {"www.example.com"}},
			expect:   []string{},
			asked:    []string{},
		},
		{
			// A single address is a network of one.
			name:    "an address",
			network: "192.0.2.9",
			hosts:   map[string][]string{"192.0.2.9": {"example.org"}},
			expect:  []string{"example.org reverse ip 192.0.2.9/32 | 192.0.2.9"},
			asked:   []string{"192.0.2.9"},
		},
		{
			// Every lookup failing is an error, and what reverse DNS found comes back with it.
			name:     "every reverse-IP lookup failing",
			network:  "192.0.2.0/31",
			pointers: stubPointerResolver{"192.0.2.1": {"www.example.com"}},
			expect:   []string{"example.com reverse dns 192.0.2.0/31 | 192.0.2.1"},
			asked:    []string{"192.0.2.0", "192.0.2.1"},
			fails:    true,
		},
		{
			// One failing of several is logged and passed over.
			name:    "one reverse-IP lookup failing",
			network: "192.0.2.0/31",
			hosts:   map[string][]string{"192.0.2.1": {"example.net"}},
			expect:  []string{"example.net reverse ip 192.0.2.0/31 | 192.0.2.1"},
			asked:   []string{"192.0.2.0", "192.0.2.1"},
		},
		{
			name:     "no key",
			network:  "192.0.2.0/31",
			pointers: stubPointerResolver{"192.0.2.1": {"www.example.com"}},
			options:  []related_config.Option{related_config.WithHackerTargetApiKey("")},
			expect:   []string{"example.com reverse dns 192.0.2.0/31 | 192.0.2.1"},
			asked:    []string{},
			fails:    true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			data := &reverseIpServer{hosts: testCase.hosts}

			found, err := data.finder(t, testCase.pointers, testCase.options...).ReverseNetwork(
				context.Background(),
				testCase.network,
			)
			if testCase.fails != (err != nil) {
				t.Errorf("%s: expected failure %v, got %v", testCase.name, testCase.fails, err)
			}

			if got := reasons(found); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected\n%q\ngot\n%q", testCase.name, testCase.expect, got)
			}

			if got := data.questions(); !slices.Equal(got, testCase.asked) {
				t.Errorf("%s: expected the addresses asked about %q, got %q", testCase.name, testCase.asked, got)
			}

			// Weak, unless reverse DNS and reverse IP agree: the network's holder named the address
			// after the domain, and the domain points at the address, which is one step more.
			for _, domain := range found {
				expect := inference.ConfidenceWeak
				if len(inference.Methods(domain.Inferences)) > 1 {
					expect = inference.ConfidenceModest
				}

				if domain.Confidence() != expect {
					t.Errorf("%s: expected %s at %d, got %d", testCase.name, domain.Domain, expect, domain.Confidence())
				}
			}
		})
	}
}

// TestReverseNetworks holds the pieces of one network to the one budget and the one limit the
// network whole would have had.
func TestReverseNetworks(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		networks []string
		pointers stubPointerResolver
		hosts    map[string][]string
		options  []related_config.Option
		expect   []string
		asked    []string
	}{
		{
			// Three pieces of four, each within a budget of four, are twelve addresses past it: only
			// the named ones are asked about, and only the first four of those. Each reason names
			// the piece its address is in.
			name:     "pieces sharing one budget",
			networks: []string{"192.0.2.8/30", "192.0.2.0/30", "192.0.2.4/30"},
			pointers: stubPointerResolver{
				"192.0.2.1":  {"a.example.net"},
				"192.0.2.5":  {"b.example.net"},
				"192.0.2.9":  {"c.example.net"},
				"192.0.2.10": {"d.example.net"},
				"192.0.2.11": {"e.example.net"},
			},
			hosts: map[string][]string{
				"192.0.2.1":  {},
				"192.0.2.5":  {"example.org"},
				"192.0.2.9":  {"example.com"},
				"192.0.2.10": {},
			},
			options: []related_config.Option{related_config.WithMaxNetworkAddresses(4)},
			expect: []string{
				"example.com reverse ip 192.0.2.8/30 | 192.0.2.9",
				"example.net reverse dns 192.0.2.0/30 | 192.0.2.1",
				"example.org reverse ip 192.0.2.4/30 | 192.0.2.5",
			},
			asked: []string{"192.0.2.1", "192.0.2.10", "192.0.2.5", "192.0.2.9"},
		},
		{
			// A piece inside another, or given twice, is walked once.
			name:     "pieces inside one another",
			networks: []string{"192.0.2.2/31", "192.0.2.0/30", "192.0.2.0/30"},
			hosts: map[string][]string{
				"192.0.2.0": {}, "192.0.2.1": {}, "192.0.2.2": {"example.org"}, "192.0.2.3": {},
			},
			expect: []string{"example.org reverse ip 192.0.2.0/30 | 192.0.2.2"},
			asked:  []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"},
		},
		{
			// Each piece within the limit, together past it.
			name:     "pieces past the limit together",
			networks: []string{"192.0.2.0/30", "192.0.2.4/30"},
			pointers: stubPointerResolver{"192.0.2.1": {"www.example.com"}},
			options:  []related_config.Option{related_config.WithMaxSweepAddresses(6)},
			expect:   []string{},
			asked:    []string{},
		},
		{
			name:     "an IPv6 piece and an empty one",
			networks: []string{"2001:db8::/126", "", "192.0.2.0/31"},
			hosts:    map[string][]string{"192.0.2.0": {}, "192.0.2.1": {"example.org"}},
			expect:   []string{"example.org reverse ip 192.0.2.0/31 | 192.0.2.1"},
			asked:    []string{"192.0.2.0", "192.0.2.1"},
		},
		{name: "no pieces", expect: []string{}, asked: []string{}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			data := &reverseIpServer{hosts: testCase.hosts}

			found, err := data.finder(t, testCase.pointers, testCase.options...).ReverseNetworks(
				t.Context(),
				testCase.networks,
			)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if got := reasons(found); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected\n%q\ngot\n%q", testCase.name, testCase.expect, got)
			}

			if got := data.questions(); !slices.Equal(got, testCase.asked) {
				t.Errorf("%s: expected the addresses asked about %q, got %q", testCase.name, testCase.asked, got)
			}
		})
	}

	if _, err := NewFinder().ReverseNetworks(t.Context(), []string{"192.0.2.0/30", "not a network"}); err == nil {
		t.Error("expected an unreadable piece to be an error")
	}
}

func TestReverseIpConfigured(t *testing.T) {
	t.Parallel()

	var nilFinder *Finder

	testCases := []struct {
		name   string
		finder *Finder
		expect bool
	}{
		{name: "a key", finder: NewFinder(related_config.WithHackerTargetApiKey("the-key")), expect: true},
		{name: "no key", finder: NewFinder()},
		{name: "no finder", finder: nilFinder},
	}

	for _, testCase := range testCases {
		if got := testCase.finder.ReverseIpConfigured(); got != testCase.expect {
			t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expect, got)
		}
	}
}

// TestReverseNetworkStopsWhenEveryCallWouldBeRefused holds that the walk stops at the first answer
// that every later call would get as well: the allowance spent, or the key refused.
func TestReverseNetworkStopsWhenEveryCallWouldBeRefused(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		answer string
		expect error
	}{
		{name: "the allowance is spent", answer: quota, expect: hackertarget.ErrQuotaExceeded},
		{name: "the key is refused", answer: "Error invalid key", expect: hackertarget.ErrInvalidKey},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			// Every address gives the answer. The walk stops at the first, so it asks no more than the
			// calls already in flight and the one waiting for a place among them.
			data := &reverseIpServer{hosts: map[string][]string{}}
			for i := range 16 {
				data.hosts["192.0.2."+strconv.Itoa(i)] = []string{testCase.answer}
			}

			found, err := data.finder(t, stubPointerResolver{}).ReverseNetwork(context.Background(), "192.0.2.0/28")
			if !errors.Is(err, testCase.expect) {
				t.Fatalf("%s: expected %v, got %v", testCase.name, testCase.expect, err)
			}

			if len(found) != 0 {
				t.Errorf("%s: expected nothing found, got %v", testCase.name, reasons(found))
			}

			if asked := len(data.questions()); asked > reverseIpConcurrency+1 {
				t.Errorf("%s: expected the walk to stop, but it asked about %d addresses", testCase.name, asked)
			}
		})
	}
}

func TestReverseNetworkCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	data := &reverseIpServer{hosts: map[string][]string{"192.0.2.1": {"example.com"}}}
	if _, err := data.finder(t, stubPointerResolver{}).ReverseNetwork(ctx, "192.0.2.0/31"); err == nil {
		t.Error("expected a cancelled context to be an error")
	}

	var finder *Finder
	if _, err := finder.ReverseNetwork(context.Background(), "192.0.2.0/31"); err == nil {
		t.Error("expected a nil finder to be an error")
	}

	if _, err := NewFinder().ReverseNetwork(context.Background(), "not a network"); err == nil {
		t.Error("expected an unreadable network to be an error")
	}

	if found, err := NewFinder().ReverseNetwork(context.Background(), ""); err != nil || found != nil {
		t.Errorf("expected nothing for no network, got %v, %v", found, err)
	}
}
