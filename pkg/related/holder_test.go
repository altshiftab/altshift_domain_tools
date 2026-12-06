package related

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/related/related_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen/internetstiftelsen_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// The holder every organisation's domain below is registered to.
const (
	exampleOrganizationNumber = "[SE]802405-0190"
	exampleOrganizationName   = "Example AB"
)

// registryStandIn answers the registry's two searches: who holds a domain, and what a number holds.
// It does what the registry does with what it is sent: refuses a body without the captcha solution,
// reads a name whatever its case and with or without the root's dot, and answers with the ASCII
// form of a name given in Unicode.
type registryStandIn struct {
	// holders maps a domain to its holder's number; an empty one is a person's. A domain missing is
	// not registered.
	holders map[string]string
	// ascii maps a domain held under a Unicode name to the form the DNS carries it in.
	ascii map[string]string
	// held maps a number to the domains it holds.
	held map[string][]string
	// listed, where above zero, is how many domains a number's answer lists before it is truncated.
	listed int
	// refusals maps a path to the code every request to it is refused with.
	refusals map[string]string
	// organization, where set, is the name an organisation holder is given in place of
	// exampleOrganizationName.
	organization string
	requests     atomic.Int64
}

func (standIn *registryStandIn) refuse(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Content-Type", internetstiftelsen.ContentType)
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, `{"code":"`+code+`","message":"refused"}`)
}

func (standIn *registryStandIn) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	standIn.requests.Add(1)

	var body map[string]string
	data, err := io.ReadAll(request.Body)
	if err != nil || json.Unmarshal(data, &body) != nil {
		standIn.refuse(writer, http.StatusBadRequest, internetstiftelsen.CodeInvalidParameter)

		return
	}
	if _, ok := body["solution"]; !ok {
		standIn.refuse(writer, http.StatusBadRequest, internetstiftelsen.CodeMissingParameter)

		return
	}
	if code, refused := standIn.refusals[request.URL.Path]; refused {
		standIn.refuse(writer, http.StatusForbidden, code)

		return
	}

	var answer any

	switch request.URL.Path {
	case internetstiftelsen.DomainSearchPath:
		domain := strings.ToLower(strings.TrimSuffix(body["domain"], "."))

		number, registered := standIn.holders[domain]
		if !registered {
			standIn.refuse(writer, http.StatusNotFound, internetstiftelsen.CodeNotFound)

			return
		}

		holder := &internetstiftelsen.Holder{Type: internetstiftelsen.HolderTypePerson, Country: "SE"}
		if number != "" {
			name := exampleOrganizationName
			if standIn.organization != "" {
				name = standIn.organization
			}

			// The trailing space is the registry's, which writes the names it holds that way.
			holder = &internetstiftelsen.Holder{
				Type:               internetstiftelsen.HolderTypeOrganization,
				Country:            "SE",
				Organization:       name + " ",
				OrganizationNumber: number,
			}
		}
		ascii, internationalized := standIn.ascii[domain]
		if !internationalized {
			ascii = domain
		}

		answer = &internetstiftelsen.DomainResponse{Domain: domain, Ascii: ascii, Holder: holder}
	case internetstiftelsen.ReverseWhoisPath:
		number := "[" + body["country"] + "]" + body["orgno"]
		names := standIn.held[number]

		listed := names
		if standIn.listed > 0 && len(names) > standIn.listed {
			listed = names[:standIn.listed]
		}

		domains := make([]*internetstiftelsen.HeldDomain, 0, len(listed))
		for _, name := range listed {
			domains = append(domains, &internetstiftelsen.HeldDomain{Name: name, DisplayName: name})
		}

		answer = &internetstiftelsen.OrganizationNumberResponse{
			OrganizationNumber: number,
			Total:              len(names),
			Truncated:          len(listed) < len(names),
			Registrars:         []*internetstiftelsen.RegistrarDomains{{Name: "Example Registrar", Domains: domains}},
		}
	default:
		standIn.refuse(writer, http.StatusNotFound, "rest_no_route")

		return
	}

	writer.Header().Set("Content-Type", internetstiftelsen.ContentType)
	if err := json.MarshalWrite(writer, answer); err != nil {
		standIn.refuse(writer, http.StatusInternalServerError, "marshal")
	}
}

// newRegistryStandIn is the registry the tests below ask: one organisation holding four domains, one
// of them under a Unicode name, and a person holding one.
func newRegistryStandIn() *registryStandIn {
	return &registryStandIn{
		holders: map[string]string{
			"example.se": exampleOrganizationNumber,
			"exämple.se": exampleOrganizationNumber,
			"private.se": "",
		},
		ascii: map[string]string{"exämple.se": "xn--exmple-cua.se"},
		held: map[string][]string{
			exampleOrganizationNumber: {"example-group.se", "example.nu", "example.se", "xn--exmple-cua.se"},
		},
	}
}

// registryClient builds a registry client that answers from the stand-in.
func registryClient(t *testing.T, standIn *registryStandIn) *internetstiftelsen.Client {
	t.Helper()

	server := httptest.NewServer(standIn)
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return internetstiftelsen.NewClient(internetstiftelsen_config.WithBaseUrl(serverUrl))
}

// registryFinder builds a finder whose registry client answers from the stand-in, with retries off
// so that a refusal is seen at once.
func registryFinder(t *testing.T, standIn *registryStandIn) *Finder {
	t.Helper()

	return NewFinder(
		related_config.WithInternetstiftelsen(registryClient(t, standIn)),
		related_config.WithFetchOptions(fetch_config.WithRetryConfig(nil)),
	)
}

func TestReverseOrganizationNumber(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		domain         string
		listed         int
		refusals       map[string]string
		expectDomains  []string
		expectRequests int64
		expectErr      error
	}{
		{
			// Every domain the number holds but the one searched from, whichever top-level domain of
			// the registry's it is under.
			name:           "an organisation's other domains are found",
			domain:         "example.se",
			expectDomains:  []string{"example-group.se", "example.nu", "xn--exmple-cua.se"},
			expectRequests: 2,
		},
		{
			// The registry is asked about the registration, and the registration itself is not
			// reported as related to a host under it.
			name:           "a host is searched as its registration",
			domain:         "www.example.se",
			expectDomains:  []string{"example-group.se", "example.nu", "xn--exmple-cua.se"},
			expectRequests: 2,
		},
		{
			// Both of which the registry reads, and the public-suffix parsing does not: the host is
			// still searched as its registration, and the registration is still not its own relative.
			name:           "a host in capitals and with the root's dot",
			domain:         "WWW.Example.SE.",
			expectDomains:  []string{"example-group.se", "example.nu", "xn--exmple-cua.se"},
			expectRequests: 2,
		},
		{
			// The registry lists it in ASCII, which is how it is known as the one searched from.
			name:           "a Unicode name is not its own relative",
			domain:         "Exämple.se",
			expectDomains:  []string{"example-group.se", "example.nu", "example.se"},
			expectRequests: 2,
		},
		{
			// The registry holds nothing there, so it is not asked at all.
			name:           "a domain outside the registry asks nothing",
			domain:         "example.com",
			expectRequests: 0,
		},
		{
			name:           "a person's domain has no number to search by",
			domain:         "private.se",
			expectRequests: 1,
		},
		{
			name:           "an unregistered domain has no holder to search by",
			domain:         "unregistered.se",
			expectRequests: 1,
		},
		{
			// What the registry did list is kept, and the warning says it is not all of it.
			name:           "a truncated answer keeps what was listed",
			domain:         "example.se",
			listed:         2,
			expectDomains:  []string{"example-group.se", "example.nu"},
			expectRequests: 2,
		},
		{
			name:           "a captcha being checked is an error, not an empty answer",
			domain:         "example.se",
			refusals:       map[string]string{internetstiftelsen.DomainSearchPath: internetstiftelsen.CodeCaptchaFailed},
			expectRequests: 1,
			expectErr:      internetstiftelsen.ErrCaptchaRequired,
		},
		{
			// The holder found and the search by its number refused: an error too, and not the
			// holder's having nothing else.
			name:           "the number search failing on its own is an error",
			domain:         "example.se",
			refusals:       map[string]string{internetstiftelsen.ReverseWhoisPath: internetstiftelsen.CodeCaptchaFailed},
			expectRequests: 2,
			expectErr:      internetstiftelsen.ErrCaptchaRequired,
		},
		{name: "no domain asks nothing", domain: "", expectRequests: 0},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			standIn := newRegistryStandIn()
			standIn.listed = testCase.listed
			standIn.refusals = testCase.refusals

			domains, err := registryFinder(t, standIn).ReverseOrganizationNumber(t.Context(), testCase.domain)

			if requests := standIn.requests.Load(); requests != testCase.expectRequests {
				t.Errorf("%s: expected %d requests, got %d", testCase.name, testCase.expectRequests, requests)
			}

			if testCase.expectErr != nil {
				if !errors.Is(err, testCase.expectErr) {
					t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expectErr, err)
				}

				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			names := make([]string, 0, len(domains))
			for _, domain := range domains {
				names = append(names, domain.Domain)
			}
			if !slices.Equal(names, testCase.expectDomains) && (len(names) != 0 || len(testCase.expectDomains) != 0) {
				t.Fatalf("%s: expected %v, got %v", testCase.name, testCase.expectDomains, names)
			}

			for _, domain := range domains {
				if domain.RegisteredDomain != domain.Domain {
					t.Errorf("%s: expected %s to be its own registration, got %q", testCase.name, domain.Domain, domain.RegisteredDomain)
				}

				if len(domain.Inferences) != 1 || domain.Inferences[0] == nil {
					t.Fatalf("%s: expected one inference on %s, got %+v", testCase.name, domain.Domain, domain.Inferences)
				}

				found := domain.Inferences[0]
				if found.Method != MethodOrganizationNumber || found.Confidence != OrganizationNumberConfidence {
					t.Errorf("%s: expected the organisation number method at its confidence, got %+v", testCase.name, found)
				}

				// The number and the registry's name for the party, without the space it writes after.
				if expected := []string{exampleOrganizationNumber, exampleOrganizationName}; !slices.Equal(found.Via, expected) {
					t.Errorf("%s: expected the steps %v, got %v", testCase.name, expected, found.Via)
				}
			}
		})
	}
}

// TestReverseOrganizationNumberStepsAreTheirOwn holds that no two domains share the slice their steps
// are kept in, so that a consumer appending to one domain's cannot rewrite another's.
func TestReverseOrganizationNumberStepsAreTheirOwn(t *testing.T) {
	t.Parallel()

	domains, err := registryFinder(t, newRegistryStandIn()).ReverseOrganizationNumber(t.Context(), "example.se")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(domains) < 2 {
		t.Fatalf("expected at least 2 domains, got %d", len(domains))
	}

	first, second := domains[0].Inferences[0], domains[1].Inferences[0]
	first.Via[0] = "rewritten"

	if second.Via[0] != exampleOrganizationNumber {
		t.Errorf("expected the second domain's steps untouched, got %v", second.Via)
	}
}

// TestReverseOrganizationNumberMalformedNumber holds what a holder's number in a shape the registry
// does not write is: an error, rather than an answer that looks like a holder with nothing else.
func TestReverseOrganizationNumberMalformedNumber(t *testing.T) {
	t.Parallel()

	standIn := newRegistryStandIn()
	standIn.holders["example.se"] = "802405-0190"

	_, err := registryFinder(t, standIn).ReverseOrganizationNumber(t.Context(), "example.se")
	if !errors.Is(err, internetstiftelsen.ErrMalformedOrganizationNumber) {
		t.Errorf("expected a malformed number, got %v", err)
	}
	if requests := standIn.requests.Load(); requests != 1 {
		t.Errorf("expected the number not to be searched, got %d requests", requests)
	}
}

func TestReverseOrganizationNumberNilFinder(t *testing.T) {
	t.Parallel()

	var finder *Finder
	if _, err := finder.ReverseOrganizationNumber(t.Context(), "example.se"); err == nil {
		t.Error("expected a nil finder to be an error")
	}
}

// TestOrganizationNumberIsARegistryRecord holds the weighting: the registry naming the same party by
// its number is worth what an address at the domain is, and more than a name that matched.
func TestOrganizationNumberIsARegistryRecord(t *testing.T) {
	t.Parallel()

	if OrganizationNumberConfidence != ReverseWhoisConfidence {
		t.Errorf(
			"expected the registry's number (%d) to be worth what an address at the domain is (%d)",
			OrganizationNumberConfidence, ReverseWhoisConfidence,
		)
	}
	if OrganizationNumberConfidence <= ReverseWhoisOrganizationConfidence {
		t.Errorf(
			"expected the registry's number (%d) to outweigh a name that matched (%d)",
			OrganizationNumberConfidence, ReverseWhoisOrganizationConfidence,
		)
	}
}

// TestReverseWhoisOrganizationTakesTheRegistrysName holds where the organisation search's name comes
// from when the caller names nobody: the registry's name for the holder of a .se or .nu domain, and
// otherwise the guess from the label.
//
// Each case maps only the term it expects to be searched, and the reverse-whois stand-in fails any
// other, so a search on the wrong name is an error rather than a quieter answer.
func TestReverseWhoisOrganizationTakesTheRegistrysName(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                   string
		domain                 string
		organization           string
		registryOrganization   string
		refusals               map[string]string
		counts                 map[string]int
		expectPurchases        int64
		expectRegistryRequests int64
		expectErr              bool
	}{
		{
			// The label would be "exempel"; the registry says the party is Example AB.
			name:                   "a .se domain's holder is searched by its registered name",
			domain:                 "exempel.se",
			counts:                 map[string]int{"Example": 2},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			name:                   "a host under it is asked about as its registration",
			domain:                 "WWW.Exempel.SE.",
			counts:                 map[string]int{"Example": 2},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			// The shared word stays: as "Example", the search would find every company with the
			// word in its name. Only the form goes, which another registry may spell as "AB".
			name:                   "a registered name keeps all but its company form",
			domain:                 "exempel.se",
			registryOrganization:   "Example Group Aktiebolag",
			counts:                 map[string]int{"Example Group": 2},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			// As every public company is registered, the "(publ)" keeping the "AB" in were it not a
			// form of its own.
			name:                   "a public company's name is searched without its form",
			domain:                 "exempel.se",
			registryOrganization:   "Example AB (publ)",
			counts:                 map[string]int{"Example": 2},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			// Shortened only from its ends, so that what is searched for is a part of the name.
			name:                   "a name the caller gives keeps a shared word between two others",
			domain:                 "exempel.se",
			organization:           "True Software Scandinavia AB",
			counts:                 map[string]int{"True Software Scandinavia": 1},
			expectPurchases:        2,
			expectRegistryRequests: 0,
		},
		{
			// A person is published without a name, so the label is all there is.
			name:                   "a person's domain falls back to the label",
			domain:                 "privat.se",
			counts:                 map[string]int{"privat": 1},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			name:                   "an unregistered domain falls back to the label",
			domain:                 "oregistrerad.se",
			counts:                 map[string]int{"oregistrerad": 1},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			// The name is a better start than the guess, not a condition of the search.
			name:                   "a registry that cannot be asked falls back to the label",
			domain:                 "exempel.se",
			refusals:               map[string]string{internetstiftelsen.DomainSearchPath: internetstiftelsen.CodeCaptchaFailed},
			counts:                 map[string]int{"exempel": 1},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			name:                   "a domain outside the registry is guessed at without asking it",
			domain:                 "exempel.com",
			counts:                 map[string]int{"exempel": 1},
			expectPurchases:        2,
			expectRegistryRequests: 0,
		},
		{
			name:                   "a name the caller gives is searched without asking the registry",
			domain:                 "exempel.se",
			organization:           "Kivra AB",
			counts:                 map[string]int{"Kivra": 1},
			expectPurchases:        2,
			expectRegistryRequests: 0,
		},
		{
			// Not searched itself, but no reason not to search the guess: the caller asked for a
			// search of the domain, not of that name.
			name:                   "a registered name that identifies nobody leaves the guess to be searched",
			domain:                 "exempel.se",
			registryOrganization:   "Data Group AB",
			counts:                 map[string]int{"exempel": 1},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			// A holding company's name, say, where the records carry the brand the domain does.
			name:                   "a registered name matching nothing leaves the guess to be searched",
			domain:                 "exempel.se",
			registryOrganization:   "Exempel Holding AB",
			counts:                 map[string]int{"Exempel Holding": 0, "exempel": 1},
			expectPurchases:        2,
			expectRegistryRequests: 1,
		},
		{
			// It matched something, which the guess would only match more broadly.
			name:                   "a registered name matching too much is not replaced by the guess",
			domain:                 "exempel.se",
			counts:                 map[string]int{"Example": 100000, "exempel": 1},
			expectPurchases:        0,
			expectRegistryRequests: 1,
		},
		{
			// "exempel" is unknown to the stand-in, so a second search of it would fail the run.
			name:                   "a guess spelled as the registered name is not searched again",
			domain:                 "exempel.se",
			registryOrganization:   "Exempel AB",
			counts:                 map[string]int{"Exempel": 0},
			expectPurchases:        0,
			expectRegistryRequests: 1,
		},
		{
			// A search that failed has not shown the name to match nothing.
			name:                   "a registered name whose search failed is not replaced by the guess",
			domain:                 "exempel.se",
			counts:                 map[string]int{"exempel": 1},
			expectPurchases:        0,
			expectRegistryRequests: 1,
			expectErr:              true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			standIn := newRegistryStandIn()
			standIn.holders["exempel.se"] = exampleOrganizationNumber
			standIn.holders["privat.se"] = ""
			standIn.refusals = testCase.refusals
			standIn.organization = testCase.registryOrganization

			var purchases atomic.Int64
			finder := whoisXmlFinder(
				t,
				reverseWhoisHandler(t, testCase.counts, &purchases),
				related_config.WithInternetstiftelsen(registryClient(t, standIn)),
			)

			_, err := finder.ReverseWhoisOrganization(t.Context(), testCase.domain, testCase.organization, nil)
			if testCase.expectErr {
				if err == nil {
					t.Errorf("%s: expected an error", testCase.name)
				}
			} else if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if got := purchases.Load(); got != testCase.expectPurchases {
				t.Errorf("%s: expected %d purchases, got %d", testCase.name, testCase.expectPurchases, got)
			}
			if got := standIn.requests.Load(); got != testCase.expectRegistryRequests {
				t.Errorf("%s: expected %d registry requests, got %d", testCase.name, testCase.expectRegistryRequests, got)
			}
		})
	}
}

// TestReverseWhoisOrganizationCancelledAtTheRegistry holds that a run cancelled while the registry is
// asked for the holder's name ends with the cancellation, rather than going on as though the registry
// had failed: no warning that it could not be asked, and no guess judged or searched for in its place.
//
//nolint:paralleltest // Replaces the default logger, which is global.
func TestReverseWhoisOrganizationCancelledAtTheRegistry(t *testing.T) {
	testCases := []struct {
		name   string
		domain string
	}{
		{name: "a label worth searching on is not searched", domain: "exempel.se"},
		{name: "and one that is not is not judged", domain: "ab.se"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			buffer := captureLogs(t)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			// The run is cancelled while the registry is answering, which it then never does: the
			// handler is held until the test is over, released before the server is closed, which
			// waits for it.
			release := make(chan struct{})
			registry := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				cancel()
				<-release
			}))
			t.Cleanup(registry.Close)
			t.Cleanup(func() { close(release) })

			registryUrl, err := url.Parse(registry.URL)
			if err != nil {
				t.Fatalf("could not parse the server url: %v", err)
			}

			var purchases atomic.Int64
			finder := whoisXmlFinder(
				t,
				reverseWhoisHandler(t, map[string]int{"exempel": 1}, &purchases),
				related_config.WithInternetstiftelsen(
					internetstiftelsen.NewClient(internetstiftelsen_config.WithBaseUrl(registryUrl)),
				),
			)

			_, err = finder.ReverseWhoisOrganization(ctx, testCase.domain, "", nil)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s: expected the cancellation, got %v", testCase.name, err)
			}
			if got := purchases.Load(); got != 0 {
				t.Errorf("%s: expected nothing bought, got %d purchases", testCase.name, got)
			}
			if buffer.Len() != 0 {
				t.Errorf("%s: expected nothing logged, got %s", testCase.name, buffer.String())
			}
		})
	}
}

// TestReverseWhoisOrganizationWithoutAKeyAsksNothing holds that a finder that cannot search does not
// ask the registry for a name to search on.
func TestReverseWhoisOrganizationWithoutAKeyAsksNothing(t *testing.T) {
	t.Parallel()

	standIn := newRegistryStandIn()
	finder := NewFinder(related_config.WithInternetstiftelsen(registryClient(t, standIn)))

	if _, err := finder.ReverseWhoisOrganization(t.Context(), "example.se", "", nil); err == nil {
		t.Error("expected an empty whoisxml api key to be an error")
	}
	if got := standIn.requests.Load(); got != 0 {
		t.Errorf("expected the registry not to be asked, got %d requests", got)
	}
}
