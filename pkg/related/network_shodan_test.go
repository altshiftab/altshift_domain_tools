package related

import (
	"context"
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
	"strings"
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

// shodanAnswer is what the stand-in Shodan says to one search: the banners it saw, on every page it
// is asked for, or a refusal.
type shodanAnswer struct {
	banners []*shodan.Banner
	// total is how many matches the answer says there are; zero says the banners are all of them.
	total int
	// emptyFrom is the first page answered with no banners; failFrom the first answered with a
	// server error. Zero answers every page alike.
	emptyFrom int
	failFrom  int
	status    int
	body      string
}

// shodanServer stands in for Shodan's host search, answering each query as told and recording what
// it was asked: a query once for each page asked for.
type shodanServer struct {
	answers map[string]*shodanAnswer
	// onAsk, where set, is called as each search is asked.
	onAsk func()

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
		page, err := strconv.Atoi(request.URL.Query().Get("page"))
		if err != nil {
			t.Errorf("expected a page number, got %q", request.URL.Query().Get("page"))
		}

		data.lock.Lock()
		data.queries = append(data.queries, query)
		data.lock.Unlock()

		if data.onAsk != nil {
			data.onAsk()
		}

		answer, ok := data.answers[query]
		if !ok {
			answer = &shodanAnswer{}
		}

		if answer.status != 0 {
			writer.WriteHeader(answer.status)
			_, _ = writer.Write([]byte(answer.body))

			return
		}

		if answer.failFrom != 0 && page >= answer.failFrom {
			writer.WriteHeader(http.StatusInternalServerError)
			_, _ = writer.Write([]byte(`{"error": "busy"}`))

			return
		}

		banners := answer.banners
		if answer.emptyFrom != 0 && page >= answer.emptyFrom {
			banners = []*shodan.Banner{}
		}

		total := answer.total
		if total == 0 {
			total = len(answer.banners)
		}

		body, err := json.Marshal(map[string]any{"matches": banners, "total": total})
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
				shodan_config.WithRequestInterval(0),
				shodan_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client()), fetch_config.WithRetryConfig(nil)),
			),
		),
	}
}

// aPage is a full page of banners, the first named and the rest at addresses outside any network
// the tests walk, which name nothing.
func aPage(named *shodan.Banner) []*shodan.Banner {
	banners := []*shodan.Banner{named}
	for index := range shodan.PageSize - 1 {
		banners = append(banners, &shodan.Banner{IpString: "198.51.100." + strconv.Itoa(index), Port: 80})
	}

	return banners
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
						Hostnames: []string{"ec2-198-51-100-7.ap-south-1.compute.amazonaws.com"},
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
			// Shodan's names read as every other source's: lowercased, without the closing dot.
			name:     "names as they are written",
			networks: []string{"192.0.2.0/30"},
			hosts:    answered(t, "192.0.2.0/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {banners: []*shodan.Banner{
					{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"WWW.EXAMPLE.COM", "mail.example.org."}},
				}},
			},
			expect: []string{
				"example.com reverse ip 192.0.2.0/30 | 192.0.2.1",
				"example.org reverse ip 192.0.2.0/30 | 192.0.2.1",
			},
			queries: []string{"net:192.0.2.0/30"},
		},
		{
			// The names on a certificate are the certificate's: Shodan lists them among the names
			// the address is known by too, and one certificate read twice is not two methods.
			name:     "a certificate's names among the address's",
			networks: []string{"192.0.2.0/30"},
			hosts:    answered(t, "192.0.2.0/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {banners: []*shodan.Banner{{
					IpString:  "192.0.2.1",
					Port:      443,
					Hostnames: []string{"www.example.com", "mail.example.org"},
					Ssl:       &shodan.Ssl{Chain: []string{pemCertificate(t, "www.example.com")}},
				}}},
			},
			expect: []string{
				"example.com certificate 192.0.2.0/30 | 192.0.2.1:443",
				"example.org reverse ip 192.0.2.0/30 | 192.0.2.1",
			},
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
			// A search charges the pages it asked for, a failed one among them, and what it read
			// before failing is kept.
			name:     "a search failing after a page",
			networks: []string{"192.0.2.0/30", "192.0.2.8/30"},
			hosts:    answered(t, "192.0.2.0/30", "192.0.2.8/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {
					banners:  aPage(&shodan.Banner{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"www.example.com"}}),
					total:    3 * shodan.PageSize,
					failFrom: 2,
				},
			},
			options: []related_config.Option{related_config.WithMaxShodanPages(2)},
			expect:  []string{"example.com reverse ip 192.0.2.0/30 | 192.0.2.1"},
			queries: []string{"net:192.0.2.0/30", "net:192.0.2.0/30"},
			check: func(t *testing.T, err error) {
				t.Helper()

				if err == nil {
					t.Error("expected the only search failing to be said")
				}
			},
		},
		{
			// A page that comes back empty was still asked for, and charged.
			name:     "an empty page",
			networks: []string{"192.0.2.0/30", "192.0.2.8/30"},
			hosts:    answered(t, "192.0.2.0/30", "192.0.2.8/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {
					banners:   aPage(&shodan.Banner{IpString: "192.0.2.1", Port: 80, Hostnames: []string{"www.example.com"}}),
					total:     shodan.PageSize + 5,
					emptyFrom: 2,
				},
				"net:192.0.2.8/30": {
					banners: aPage(&shodan.Banner{IpString: "192.0.2.9", Port: 80, Hostnames: []string{"www.example.org"}}),
					total:   3 * shodan.PageSize,
				},
			},
			options: []related_config.Option{related_config.WithMaxShodanPages(3)},
			expect: []string{
				"example.com reverse ip 192.0.2.0/30 | 192.0.2.1",
				"example.org reverse ip 192.0.2.8/30 | 192.0.2.9",
			},
			queries: []string{"net:192.0.2.0/30", "net:192.0.2.0/30", "net:192.0.2.8/30"},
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
			// A key the API knows, refused for its plan or its credits, stops the searching too.
			name:     "a refused plan",
			networks: []string{"192.0.2.0/30", "192.0.2.8/30"},
			hosts:    answered(t, "192.0.2.0/30", "192.0.2.8/30"),
			answers: map[string]*shodanAnswer{
				"net:192.0.2.0/30": {status: http.StatusForbidden, body: `{"error": "Please upgrade your API plan to use filters or paging."}`},
			},
			expect:  []string{},
			queries: []string{"net:192.0.2.0/30"},
			check: func(t *testing.T, err error) {
				t.Helper()

				if !errors.Is(err, shodan.ErrRefused) || errors.Is(err, shodan.ErrInvalidKey) {
					t.Errorf("expected the refusal of a known key, got %v", err)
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

// TestShodanEvidenceCombines holds why a certificate is a method of its own, and when it is not: an
// address's reverse DNS naming it and the address presenting a certificate for it are two things,
// and together worth more; the certificate's names that Shodan copies among the address's are one.
func TestShodanEvidenceCombines(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		pointers stubPointerResolver
		expect   inference.Confidence
	}{
		{name: "a certificate alone", pointers: stubPointerResolver{}, expect: CertificateConfidence},
		{
			name:     "reverse dns and a certificate",
			pointers: stubPointerResolver{"192.0.2.1": {"www.example.com"}},
			expect:   inference.ConfidenceModest,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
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
			found, err := data.finder(t, testCase.pointers, stand.options(t)...).ReverseNetworks(
				t.Context(),
				[]string{"192.0.2.0/30"},
			)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if len(found) != 1 || found[0].Confidence() != testCase.expect {
				t.Errorf("%s: expected one domain at %v, got %q", testCase.name, testCase.expect, reasons(found))
			}
		})
	}
}

// TestReverseNetworksStopsWhenCancelledDuringShodan holds that a walk cancelled while Shodan is
// searched goes no further, and says so once.
func TestReverseNetworksStopsWhenCancelledDuringShodan(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	stand := &shodanServer{onAsk: cancel}
	data := &reverseIpServer{hosts: answered(t, "192.0.2.0/30")}

	_, err := data.finder(t, stubPointerResolver{}, stand.options(t)...).ReverseNetworks(ctx, []string{"192.0.2.0/30"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the cancellation, got %v", err)
	}
	if count := strings.Count(err.Error(), context.Canceled.Error()); count != 1 {
		t.Errorf("expected the cancellation said once, got %d times: %v", count, err)
	}
	if asked := data.questions(); len(asked) != 0 {
		t.Errorf("expected no reverse-IP lookups, got %q", asked)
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
