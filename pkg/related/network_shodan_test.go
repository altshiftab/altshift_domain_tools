package related

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/altshiftab/altshift_domain_tools/pkg/inference"
	"github.com/altshiftab/altshift_domain_tools/pkg/related/related_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan/shodan_config"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// pemCertificate builds a self-signed certificate in PEM for a service to present.
func pemCertificate(t *testing.T, commonName string, dnsNames ...string) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate a key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("could not create a certificate: %v", err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// shodanAnswer is what the stand-in Shodan says to one search: the banners it saw, or a refusal.
type shodanAnswer struct {
	banners []*shodan.Banner
	status  int
	body    string
}

// shodanServer stands in for Shodan's host search, answering each query as told and recording what
// it was asked.
type shodanServer struct {
	answers map[string]*shodanAnswer

	lock    sync.Mutex
	queries []string
}

func (data *shodanServer) asked() []string {
	data.lock.Lock()
	defer data.lock.Unlock()

	return slices.Clone(data.queries)
}

// options points a finder at the stand-in, with a key.
func (data *shodanServer) options(t *testing.T) []related_config.Option {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		query := request.URL.Query().Get("query")

		data.lock.Lock()
		data.queries = append(data.queries, query)
		data.lock.Unlock()

		answer, ok := data.answers[query]
		if !ok {
			answer = &shodanAnswer{}
		}

		if answer.status != 0 {
			writer.WriteHeader(answer.status)
			_, _ = writer.Write([]byte(answer.body))

			return
		}

		body, err := json.Marshal(map[string]any{"matches": answer.banners, "total": len(answer.banners)})
		if err != nil {
			t.Errorf("could not marshal: %v", err)
		}
		_, _ = writer.Write(body)
	}))
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return []related_config.Option{
		related_config.WithShodanApiKey("shodan-key"),
		related_config.WithShodan(
			shodan.NewClient(
				shodan_config.WithBaseUrl(serverUrl),
				shodan_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client())),
			),
		),
	}
}

// answered is the reverse-IP stand-in's answers for every address of the networks: each one known,
// and serving nothing, so that the lookups the walk makes are answered rather than failing.
func answered(t *testing.T, networks ...string) map[string][]string {
	t.Helper()

	hosts := make(map[string][]string)

	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			t.Fatalf("could not parse %q: %v", network, err)
		}

		for address := prefix.Addr(); prefix.Contains(address); address = address.Next() {
			hosts[address.String()] = []string{}
		}
	}

	return hosts
}

// tenants are more distinct registrations than the shared-hosting limit allows one address.
func tenants() []string {
	names := make([]string, 0, DefaultSharedHostingDomainLimit+1)
	for index := range DefaultSharedHostingDomainLimit + 1 {
		names = append(names, "tenant"+strconv.Itoa(index)+".net")
	}

	return names
}

func TestReverseNetworksReadsShodan(t *testing.T) {
	t.Parallel()

	service := pemCertificate(t, "shop.example.com", "example.org", "*.example.net")

	testCases := []struct {
		name     string
		networks []string
		pointers stubPointerResolver
		hosts    map[string][]string
		answers  map[string]*shodanAnswer
		options  []related_config.Option
		// noShodan leaves the finder without a Shodan key.
		noShodan bool
		expect   []string
		queries  []string
		check    func(t *testing.T, err error)
	}{
		{
			// The names an address is known by are reverse IP, and the names on its certificate are
			// a method of their own, at the lowest port presenting it. A provider's own name, an
			// address everyone is on and an address outside the walk lead nowhere.
			name:     "names and certificates",
			networks: []string{"192.0.2.0/24"},
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/24": {banners: []*shodan.Banner{
					{
						IpString:  "192.0.2.10",
						Port:      8443,
						Hostnames: []string{"www.example.com"},
						Ssl:       &shodan.Ssl{Chain: []string{service}},
					},
					{IpString: "192.0.2.10", Port: 443, Ssl: &shodan.Ssl{Chain: []string{service}}},
					{
						IpString:  "192.0.2.20",
						Port:      25,
						Hostnames: []string{"ec2-3-111-85-142.ap-south-1.compute.amazonaws.com"},
					},
					// An address everyone is on, by the names it is known by and by its certificate.
					{IpString: "192.0.2.30", Port: 80, Hostnames: tenants()},
					{
						IpString: "192.0.2.31",
						Port:     443,
						Ssl:      &shodan.Ssl{Chain: []string{pemCertificate(t, "tenant0.net", tenants()...)}},
					},
					{IpString: "198.51.100.1", Port: 80, Hostnames: []string{"elsewhere.example.se"}},
				}},
			},
			expect: []string{
				"example.com reverse ip 192.0.2.0/24 | 192.0.2.10",
				"example.com certificate 192.0.2.0/24 | 192.0.2.10:443",
				"example.net certificate 192.0.2.0/24 | 192.0.2.10:443",
				"example.org certificate 192.0.2.0/24 | 192.0.2.10:443",
			},
			queries: []string{"net:192.0.2.0/24"},
		},
		{
			// What Shodan knows an address by and what the reverse-IP lookup says it serves are one
			// piece of evidence, found twice.
			name:     "the same name from both",
			networks: []string{"192.0.2.0/30"},
			hosts:    map[string][]string{"192.0.2.0": {}, "192.0.2.1": {"example.com"}, "192.0.2.2": {}, "192.0.2.3": {}},
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {banners: []*shodan.Banner{
					{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"www.example.com"}},
				}},
			},
			expect:  []string{"example.com reverse ip 192.0.2.0/30 | 192.0.2.1"},
			queries: []string{"net:192.0.2.0/30"},
		},
		{
			// A name the address's own reverse DNS gives is that method's: Shodan lists it among
			// the names the address is known by, and one record read twice is not two methods.
			name:     "a name its reverse dns gives",
			networks: []string{"192.0.2.0/30"},
			pointers: stubPointerResolver{"192.0.2.1": {"www.example.com"}},
			hosts:    answered(t, "192.0.2.0/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {banners: []*shodan.Banner{
					{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"www.example.com", "mail.example.org"}},
				}},
			},
			expect: []string{
				"example.com reverse dns 192.0.2.0/30 | 192.0.2.1",
				"example.org reverse ip 192.0.2.0/30 | 192.0.2.1",
			},
			queries: []string{"net:192.0.2.0/30"},
		},
		{
			// The pages are one budget across the pieces: past it, the rest are not searched.
			name:     "pieces sharing the page budget",
			networks: []string{"192.0.2.0/30", "192.0.2.8/30"},
			hosts:    answered(t, "192.0.2.0/30", "192.0.2.8/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {banners: []*shodan.Banner{
					{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"www.example.com"}},
				}},
			},
			options: []related_config.Option{related_config.WithMaxShodanPages(1)},
			expect:  []string{"example.com reverse ip 192.0.2.0/30 | 192.0.2.1"},
			queries: []string{"net:192.0.2.0/30"},
		},
		{
			// A refused key stops the searching, and is said; what reverse DNS found still comes back.
			name:     "a refused key",
			networks: []string{"192.0.2.0/30", "192.0.2.8/30"},
			pointers: stubPointerResolver{"192.0.2.1": {"host.example.se"}},
			hosts:    answered(t, "192.0.2.0/30", "192.0.2.8/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {status: http.StatusUnauthorized, body: "<html>401 Unauthorized</html>"},
			},
			expect:  []string{"example.se reverse dns 192.0.2.0/30 | 192.0.2.1"},
			queries: []string{"net:192.0.2.0/30"},
			check: func(t *testing.T, err error) {
				t.Helper()

				if !errors.Is(err, shodan.ErrInvalidKey) {
					t.Errorf("expected the refused key, got %v", err)
				}
			},
		},
		{
			// One piece failing is that piece's; the others are still searched, and nothing is said.
			name:     "one piece failing",
			networks: []string{"192.0.2.0/30", "192.0.2.8/30"},
			hosts:    answered(t, "192.0.2.0/30", "192.0.2.8/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {status: http.StatusInternalServerError, body: "{\"error\": \"busy\"}"},
				"net:192.0.2.8/30": {banners: []*shodan.Banner{
					{IpString: "192.0.2.9", Port: 80, Hostnames: []string{"www.example.org"}},
				}},
			},
			expect:  []string{"example.org reverse ip 192.0.2.8/30 | 192.0.2.9"},
			queries: []string{"net:192.0.2.0/30", "net:192.0.2.8/30"},
		},
		{
			// Without a HackerTarget key the search says so, unless Shodan failed: a caller that
			// knows it gave no key passes over that error, and must not pass over the failure.
			name:     "no reverse-ip key and every search failing",
			networks: []string{"192.0.2.0/30"},
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {status: http.StatusInternalServerError, body: "{\"error\": \"busy\"}"},
			},
			options: []related_config.Option{related_config.WithHackerTargetApiKey("")},
			expect:  []string{},
			queries: []string{"net:192.0.2.0/30"},
			check: func(t *testing.T, err error) {
				t.Helper()

				if err == nil {
					t.Fatal("expected the failed search to be said")
				}
				if _, noKey := errors.AsType[*empty_error.Error](err); noKey {
					t.Errorf("expected the failed search rather than the missing key, got %v", err)
				}
			},
		},
		{
			name:     "no reverse-ip key and the search answering",
			networks: []string{"192.0.2.0/30"},
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {banners: []*shodan.Banner{
					{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"www.example.com"}},
				}},
			},
			options: []related_config.Option{related_config.WithHackerTargetApiKey("")},
			expect:  []string{"example.com reverse ip 192.0.2.0/30 | 192.0.2.1"},
			queries: []string{"net:192.0.2.0/30"},
			check: func(t *testing.T, err error) {
				t.Helper()

				if _, noKey := errors.AsType[*empty_error.Error](err); !noKey {
					t.Errorf("expected the missing key, got %v", err)
				}
			},
		},
		{
			name:     "no shodan key asks nothing of it",
			networks: []string{"192.0.2.0/30"},
			hosts:    answered(t, "192.0.2.0/30"),
			noShodan: true,
			expect:   []string{},
			queries:  []string{},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			stand := &shodanServer{answers: testCase.answers}

			options := slices.Clone(testCase.options)
			if !testCase.noShodan {
				options = append(stand.options(t), options...)
			}

			data := &reverseIpServer{hosts: testCase.hosts}
			found, err := data.finder(t, testCase.pointers, options...).ReverseNetworks(t.Context(), testCase.networks)

			if testCase.check != nil {
				testCase.check(t, err)
			} else if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if got := reasons(found); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected\n%q\ngot\n%q", testCase.name, testCase.expect, got)
			}

			if got := stand.asked(); !slices.Equal(got, testCase.queries) {
				t.Errorf("%s: expected the searches %q, got %q", testCase.name, testCase.queries, got)
			}
		})
	}
}

// TestShodanEvidenceCombines holds why a certificate is a method of its own: a name resolving to an
// address and the address presenting a certificate for it are two things, and together worth more.
func TestShodanEvidenceCombines(t *testing.T) {
	t.Parallel()

	stand := &shodanServer{answers: map[string]*shodanAnswer{
		"net:192.0.2.0/30": {banners: []*shodan.Banner{{
			IpString:  "192.0.2.1",
			Port:      443,
			Hostnames: []string{"www.example.com"},
			Ssl:       &shodan.Ssl{Chain: []string{pemCertificate(t, "www.example.com")}},
		}}},
	}}

	data := &reverseIpServer{hosts: answered(t, "192.0.2.0/30")}
	found, err := data.finder(t, stubPointerResolver{}, stand.options(t)...).ReverseNetworks(
		t.Context(),
		[]string{"192.0.2.0/30"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(found) != 1 || found[0].Confidence() != inference.ConfidenceModest {
		t.Errorf("expected one domain raised by the two methods agreeing, got %q", reasons(found))
	}
}

func TestShodanConfigured(t *testing.T) {
	t.Parallel()

	var nilFinder *Finder

	testCases := []struct {
		name   string
		finder *Finder
		expect bool
	}{
		{name: "a key", finder: NewFinder(related_config.WithShodanApiKey("shodan-key")), expect: true},
		{name: "no key", finder: NewFinder()},
		{name: "no finder", finder: nilFinder},
	}

	for _, testCase := range testCases {
		if got := testCase.finder.ShodanConfigured(); got != testCase.expect {
			t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expect, got)
		}
	}
}
