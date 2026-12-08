package shodan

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
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan/shodan_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// testKey is the key the tests search with, which an error must not quote.
//
//nolint:gosec // G101: a made-up key.
const testKey = "shodan-test-key-0001"

// serverClient is a client pointed at the test server.
func serverClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return NewClient(
		shodan_config.WithBaseUrl(serverUrl),
		shodan_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client())),
	)
}

// pemCertificate builds a self-signed certificate in PEM. Nothing here checks a signature, so a
// service's need not be signed by the authority beside it.
func pemCertificate(t *testing.T, commonName string, dnsNames []string, isCa bool) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate a key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCa,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("could not create a certificate: %v", err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestCertificateNames(t *testing.T) {
	t.Parallel()

	service := pemCertificate(t, "Example.COM", []string{"www.example.com", "*.example.org", "mail.example.net."}, false)
	authority := pemCertificate(t, "Example Root CA", nil, true)

	testCases := []struct {
		name   string
		banner *Banner
		expect []string
	}{
		{
			// The names lower-cased and distinct, a wildcard as the name under it, and the common
			// name among them.
			name:   "the service's names",
			banner: &Banner{Ssl: &Ssl{Chain: []string{service, authority}}},
			expect: []string{"example.com", "example.org", "mail.example.net", "www.example.com"},
		},
		{
			// A chain need not open with the service's own: the authority's is passed over.
			name:   "the authority first",
			banner: &Banner{Ssl: &Ssl{Chain: []string{authority, service}}},
			expect: []string{"example.com", "example.org", "mail.example.net", "www.example.com"},
		},
		{
			// A common name that is a product's name or an address names no host.
			name: "a common name that is not a host name",
			banner: &Banner{Ssl: &Ssl{Chain: []string{
				pemCertificate(t, "FortiGate Appliance", []string{"vpn.example.com"}, false),
			}}},
			expect: []string{"vpn.example.com"},
		},
		{
			name:   "a chain that does not parse",
			banner: &Banner{Ssl: &Ssl{Chain: []string{"not a certificate", authority}}},
		},
		{name: "no certificate", banner: &Banner{}},
		{name: "no banner"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := testCase.banner.CertificateNames(); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expect, got)
			}
		})
	}
}

// pagedServer answers a search with total banners, PageSize to a page, and records the pages and
// queries it was asked for.
type pagedServer struct {
	total int

	lock    sync.Mutex
	pages   []int
	queries []url.Values
}

func (paged *pagedServer) handler(t *testing.T) http.HandlerFunc {
	t.Helper()

	return func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != HostSearchPath {
			t.Errorf("expected the host search path, got %q", request.URL.Path)
		}

		query := request.URL.Query()
		page, err := strconv.Atoi(query.Get("page"))
		if err != nil {
			t.Errorf("expected a page number, got %q", query.Get("page"))
		}

		paged.lock.Lock()
		paged.pages = append(paged.pages, page)
		paged.queries = append(paged.queries, query)
		paged.lock.Unlock()

		matches := make([]*Banner, 0, PageSize)
		for index := (page - 1) * PageSize; index < min(page*PageSize, paged.total); index++ {
			matches = append(matches, &Banner{
				IpString:  "192.0.2." + strconv.Itoa(index%256),
				Port:      443,
				Hostnames: []string{"www.example.com"},
			})
		}

		data, err := json.Marshal(&searchResponse{Matches: matches, Total: paged.total})
		if err != nil {
			t.Errorf("could not marshal: %v", err)
		}
		_, _ = writer.Write(data)
	}
}

func TestSearch(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		total        int
		maxPages     int
		expectPages  []int
		expectRead   int
		expectTotals int
	}{
		{name: "one short page", total: 3, maxPages: 10, expectPages: []int{1}, expectRead: 3, expectTotals: 3},
		{
			name: "pages until the short one", total: 250, maxPages: 10,
			expectPages: []int{1, 2, 3}, expectRead: 250, expectTotals: 250,
		},
		{
			// A full last page is the last when the total says so, rather than costing a credit to
			// be told nothing is left.
			name: "a full last page", total: 200, maxPages: 10,
			expectPages: []int{1, 2}, expectRead: 200, expectTotals: 200,
		},
		{
			// The limit stops the reading, and the total says how much was left.
			name: "stopped at the limit", total: 450, maxPages: 2,
			expectPages: []int{1, 2}, expectRead: 200, expectTotals: 450,
		},
		{name: "a limit below one reads one page", total: 450, expectPages: []int{1}, expectRead: 100, expectTotals: 450},
		{name: "nothing matched", total: 0, maxPages: 10, expectPages: []int{1}, expectRead: 0, expectTotals: 0},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			paged := &pagedServer{total: testCase.total}
			server := httptest.NewServer(paged.handler(t))
			defer server.Close()

			result, err := serverClient(t, server).Search(
				t.Context(),
				NetworkQuery("192.0.2.0/24"),
				testKey,
				testCase.maxPages,
			)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if len(result.Banners) != testCase.expectRead || result.Total != testCase.expectTotals {
				t.Errorf(
					"%s: expected %d read of %d, got %d of %d",
					testCase.name, testCase.expectRead, testCase.expectTotals, len(result.Banners), result.Total,
				)
			}

			if !slices.Equal(paged.pages, testCase.expectPages) {
				t.Errorf("%s: expected the pages %v, got %v", testCase.name, testCase.expectPages, paged.pages)
			}

			for _, query := range paged.queries {
				if query.Get("query") != "net:192.0.2.0/24" || query.Get("key") != testKey {
					t.Errorf("%s: expected the query and the key, got %v", testCase.name, query)
				}
			}
		})
	}
}

func TestSearchRefusals(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		status        int
		body          string
		expect        error
		expectMessage string
	}{
		{
			// As the API answers a key it does not know: a 401 and a page of HTML.
			name:   "a refused key",
			status: http.StatusUnauthorized,
			body:   "<html><head><title>401 Unauthorized</title></head></html>",
			expect: ErrInvalidKey,
		},
		{
			name:          "a refusal in the body of a 200",
			status:        http.StatusOK,
			body:          `{"error": "Access denied (403 Forbidden)"}`,
			expectMessage: "Access denied (403 Forbidden)",
		},
		{
			name:          "a refusal in the body of another status",
			status:        http.StatusForbidden,
			body:          `{"error": "Please upgrade your API plan to use filters or paging."}`,
			expectMessage: "Please upgrade your API plan",
		},
		{name: "a body that is not json", status: http.StatusOK, body: "not json"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(testCase.status)
				_, _ = writer.Write([]byte(testCase.body))
			}))
			defer server.Close()

			result, err := serverClient(t, server).Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 1)
			if err == nil {
				t.Fatalf("%s: expected an error, got %+v", testCase.name, result)
			}
			if testCase.expect != nil && !errors.Is(err, testCase.expect) {
				t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expect, err)
			}
			if !strings.Contains(err.Error(), testCase.expectMessage) {
				t.Errorf("%s: expected the error to say %q, got %v", testCase.name, testCase.expectMessage, err)
			}
			if strings.Contains(err.Error(), testKey) {
				t.Errorf("%s: the error quotes the key: %v", testCase.name, err)
			}
		})
	}
}

// TestSearchKeepsTheKeyOutOfAFailedRequest holds what the key in the query string costs: a request
// that fails before any answer has an error quoting its URL, and that error ends up in a log.
func TestSearchKeepsTheKeyOutOfAFailedRequest(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	client := serverClient(t, server)
	// Closed before it is asked, so the request fails in the transport.
	server.Close()

	_, err := client.Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 1)
	if err == nil {
		t.Fatal("expected an error from a closed server")
	}
	if strings.Contains(err.Error(), testKey) {
		t.Errorf("the error quotes the key: %v", err)
	}
	// The URL is still there for an operator to read, only without the key.
	if !strings.Contains(err.Error(), HostSearchPath) {
		t.Errorf("expected the error to quote the URL without the key, got %v", err)
	}
}

func TestArgumentChecks(t *testing.T) {
	t.Parallel()

	var nilClient *Client
	if _, err := nilClient.Search(t.Context(), "net:192.0.2.0/24", testKey, 1); err == nil {
		t.Error("expected a nil client to be an error")
	}

	if _, err := NewClient().Search(t.Context(), "net:192.0.2.0/24", "", 1); err == nil {
		t.Error("expected an empty api key to be an error")
	}

	result, err := NewClient().Search(t.Context(), "", testKey, 1)
	if err != nil || result != nil {
		t.Errorf("expected an empty query to search nothing, got %+v, %v", result, err)
	}
}
