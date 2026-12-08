package shodan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan/shodan_config"
	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor"
	altshiftLog "github.com/altshiftab/utils_go/pkg/log"
	"github.com/altshiftab/utils_go/pkg/log/error_logger"
)

// testKey is the key the tests search with, which an error must not quote.
//
//nolint:gosec // G101: a made-up key.
const testKey = "shodan-test-key-0001"

// serverClient is a client pointed at the test server, sending its requests as they come and asking
// for nothing twice: the pacing and the retries have tests of their own.
func serverClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return NewClient(
		shodan_config.WithBaseUrl(serverUrl),
		shodan_config.WithRequestInterval(0),
		shodan_config.WithFetchOptions(fetch_config.WithHttpClient(server.Client()), fetch_config.WithRetryConfig(nil)),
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
			name:   "a common name that is an address",
			banner: &Banner{Ssl: &Ssl{Chain: []string{pemCertificate(t, "192.0.2.10", nil, false)}}},
			expect: []string{},
		},
		{
			// Free text with a dot in it is still free text.
			name: "an e-mail address and a distinguished name",
			banner: &Banner{Ssl: &Ssl{Chain: []string{
				pemCertificate(t, "admin@example.com", []string{"cn=example.org", "mail.example.net"}, false),
			}}},
			expect: []string{"mail.example.net"},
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

func TestNames(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		banner *Banner
		expect []string
	}{
		{
			// As every other source gives its names: lowercased, without the closing dot, once.
			name: "names as a host is known by",
			banner: &Banner{Hostnames: []string{
				"WWW.EXAMPLE.COM", "www.example.org.", " mail.Example.net ", "www.example.com", "_dmarc.example.se",
			}},
			expect: []string{"_dmarc.example.se", "mail.example.net", "www.example.com", "www.example.org"},
		},
		{
			name:   "what names no host",
			banner: &Banner{Hostnames: []string{"localhost", "192.0.2.10", "admin@example.com", "a..example.com", ""}},
			expect: []string{},
		},
		{name: "no names", banner: &Banner{}, expect: []string{}},
		{name: "no banner"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := testCase.banner.Names(); !slices.Equal(got, testCase.expect) {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expect, got)
			}
		})
	}
}

// pagedServer answers a search with total banners, PageSize to a page, and records the pages and
// queries it was asked for.
type pagedServer struct {
	total int
	// failFrom is the first page answered with a server error; zero answers every page.
	failFrom int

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

		if paged.failFrom != 0 && page >= paged.failFrom {
			writer.WriteHeader(http.StatusInternalServerError)
			_, _ = writer.Write([]byte(`{"error": "busy"}`))

			return
		}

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

			if result.Pages != len(testCase.expectPages) {
				t.Errorf("%s: expected %d pages counted, got %d", testCase.name, len(testCase.expectPages), result.Pages)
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
				if query.Get("query") != "net:192.0.2.0/24" || query.Get(KeyParameter) != testKey {
					t.Errorf("%s: expected the query and the key, got %v", testCase.name, query)
				}
			}
		})
	}
}

// TestSearchKeepsWhatItReadBeforeAFailure holds that the pages read before a failure come back with
// it, and that the failed page counts among the pages asked for: both were paid for.
func TestSearchKeepsWhatItReadBeforeAFailure(t *testing.T) {
	t.Parallel()

	paged := &pagedServer{total: 300, failFrom: 2}
	server := httptest.NewServer(paged.handler(t))
	defer server.Close()

	result, err := serverClient(t, server).Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 10)
	if err == nil {
		t.Fatal("expected the failed page to be an error")
	}

	if result == nil || len(result.Banners) != PageSize || result.Total != 300 || result.Pages != 2 {
		t.Errorf("expected the first page read and two pages counted, got %+v", result)
	}
}

func TestSearchRefusals(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		status        int
		body          string
		expect        error
		expectNot     error
		expectMessage string
	}{
		{
			// As the API answers a key it does not know: a 401 and a page of HTML.
			name:   "an unknown key",
			status: http.StatusUnauthorized,
			body:   "<html><head><title>401 Unauthorized</title></head></html>",
			expect: ErrInvalidKey,
		},
		{
			// A 401 with a word of the API's own is a key it knows, refused this search: refused,
			// but not invalid.
			name:          "a known key refused",
			status:        http.StatusUnauthorized,
			body:          `{"error": "Insufficient query credits"}`,
			expect:        ErrRefused,
			expectNot:     ErrInvalidKey,
			expectMessage: "Insufficient query credits",
		},
		{
			name:          "a refusal in the body of a 200",
			status:        http.StatusOK,
			body:          `{"error": "Access denied (403 Forbidden)"}`,
			expectNot:     ErrRefused,
			expectMessage: "Access denied (403 Forbidden)",
		},
		{
			name:          "a refusal of the plan",
			status:        http.StatusForbidden,
			body:          `{"error": "Please upgrade your API plan to use filters or paging."}`,
			expect:        ErrRefused,
			expectNot:     ErrInvalidKey,
			expectMessage: "Please upgrade your API plan",
		},
		{name: "a body that is not json", status: http.StatusOK, body: "not json", expectNot: ErrRefused},
		{name: "a server error", status: http.StatusBadGateway, body: "bad gateway", expectNot: ErrRefused},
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
			if testCase.expectNot != nil && errors.Is(err, testCase.expectNot) {
				t.Errorf("%s: expected no %v, got %v", testCase.name, testCase.expectNot, err)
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

// loggedError is the line an error is logged as by a logger that reads the HTTP context out of it, as
// the services do: the request's URL, its headers and the response's.
func loggedError(t *testing.T, err error) string {
	t.Helper()

	var buffer bytes.Buffer
	logger := error_logger.NewWithErrorContextExtractor(
		slog.NewJSONHandler(&buffer, nil),
		&altshiftLog.ErrorContextExtractor{ContextExtractors: []altshiftLog.ContextExtractor{http_context_extractor.New()}},
	)
	logger.ErrorContext(altshiftContext.WithError(t.Context(), err), "The search failed.")

	return buffer.String()
}

// TestSearchKeepsTheKeyOutOfItsErrors holds what the key in the query string would cost: an error
// quoting the request's URL, or carrying the request, ends up in a log. However the request fails,
// neither the error nor the line it is logged as has the key, while the server had it.
func TestSearchKeepsTheKeyOutOfItsErrors(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		handler http.HandlerFunc
		// closed closes the server before it is asked, so that the request fails in the transport.
		closed  bool
		options []fetch_config.Option
		// logsRequest is whether the line shows the request, which it does where the failure came
		// after an answer began.
		logsRequest bool
	}{
		{name: "a refused connection", closed: true},
		{
			name: "a body cut short",
			handler: func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Length", "1000")
				_, _ = writer.Write([]byte(`{"matches": [`))
			},
			logsRequest: true,
		},
		{
			name: "a body too large",
			handler: func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(bytes.Repeat([]byte(" "), 100))
			},
			options:     []fetch_config.Option{fetch_config.WithMaxResponseBodySize(10)},
			logsRequest: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var (
				lock     sync.Mutex
				received []string
			)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				lock.Lock()
				received = append(received, request.URL.Query().Get(KeyParameter))
				lock.Unlock()

				testCase.handler(writer, request)
			}))
			client := serverClient(t, server)
			if testCase.closed {
				server.Close()
			} else {
				defer server.Close()
			}

			_, err := client.Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 1, testCase.options...)
			if err == nil {
				t.Fatalf("%s: expected an error", testCase.name)
			}
			if strings.Contains(err.Error(), testKey) {
				t.Errorf("%s: the error quotes the key: %v", testCase.name, err)
			}

			line := loggedError(t, err)
			if strings.Contains(line, testKey) {
				t.Errorf("%s: the logged error has the key: %s", testCase.name, line)
			}
			// What would have had the key is there, so the line shows something rather than nothing.
			if testCase.logsRequest && !strings.Contains(line, HostSearchPath) {
				t.Errorf("%s: expected the line to show the request, got %s", testCase.name, line)
			}

			lock.Lock()
			defer lock.Unlock()
			if !testCase.closed && !slices.Equal(received, []string{testKey}) {
				t.Errorf("%s: expected the server to have the key, got %q", testCase.name, received)
			}
		})
	}
}

// TestSearchKeepsTheKeyFromOtherHosts holds that a redirect away from the API goes without the key.
func TestSearchKeepsTheKeyFromOtherHosts(t *testing.T) {
	t.Parallel()

	var (
		lock     sync.Mutex
		received []string
	)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		lock.Lock()
		received = append(received, request.URL.RawQuery)
		lock.Unlock()

		_, _ = writer.Write([]byte(`{"matches": [], "total": 0}`))
	}))
	defer elsewhere.Close()

	api := httptest.NewServer(http.RedirectHandler(elsewhere.URL+HostSearchPath+"?query=net%3A192.0.2.0%2F24", http.StatusFound))
	defer api.Close()

	if _, err := serverClient(t, api).Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 1); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	lock.Lock()
	defer lock.Unlock()
	if len(received) != 1 || strings.Contains(received[0], testKey) {
		t.Errorf("expected the other host asked once without the key, got %q", received)
	}
}

// TestKeyTransport holds the transport to adding the key to the API's requests only, and to giving
// back a response to the request it was handed rather than to its keyed copy, which the caller is
// never to see.
func TestKeyTransport(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		url       string
		expectKey string
	}{
		{name: "the api", url: "https://api.example.test/shodan/host/search?query=net%3A192.0.2.0%2F24", expectKey: testKey},
		{name: "another host", url: "https://other.example.test/shodan/host/search"},
		{name: "the api over plain http", url: "http://api.example.test/shodan/host/search"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var sentKey string
			transport := &keyTransport{
				base: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					sentKey = request.URL.Query().Get(KeyParameter)

					return answer(request, http.StatusOK, ""), nil
				}),
				scheme: "https",
				host:   "api.example.test",
				apiKey: testKey,
			}

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, testCase.url, nil)
			if err != nil {
				t.Fatalf("could not build the request: %v", err)
			}

			response, err := transport.RoundTrip(request)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			defer response.Body.Close()

			if sentKey != testCase.expectKey {
				t.Errorf("%s: expected the key %q sent, got %q", testCase.name, testCase.expectKey, sentKey)
			}
			if response.Request != request || strings.Contains(request.URL.String(), testKey) {
				t.Errorf("%s: expected the response to the caller's request, without the key", testCase.name)
			}
		})
	}
}

// roundTripFunc is a transport answering from a function, which a test in a bubble needs: a real
// server's connections are outside it.
type roundTripFunc func(request *http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

// answer is a response with a body, as a transport gives one.
func answer(request *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

// fullPage is a page of PageSize banners, of a search matching three pages' worth.
func fullPage(t *testing.T) string {
	t.Helper()

	matches := make([]*Banner, PageSize)
	for index := range matches {
		matches[index] = &Banner{IpString: "192.0.2." + strconv.Itoa(index), Port: 443}
	}

	data, err := json.Marshal(&searchResponse{Matches: matches, Total: 3 * PageSize})
	if err != nil {
		t.Fatalf("could not marshal: %v", err)
	}

	return string(data)
}

// bubbleClient is a client in a synctest bubble, answering from the function, at the default pace
// and with the default retries.
func bubbleClient(answer roundTripFunc) *Client {
	return NewClient(shodan_config.WithFetchOptions(fetch_config.WithHttpClient(&http.Client{Transport: answer})))
}

// TestSearchKeepsToThePace holds the client to one request a second, across the pages of a search
// and across searches made at once.
func TestSearchKeepsToThePace(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		page := fullPage(t)

		var (
			lock sync.Mutex
			sent []time.Time
		)
		client := bubbleClient(func(request *http.Request) (*http.Response, error) {
			lock.Lock()
			sent = append(sent, time.Now())
			lock.Unlock()

			return answer(request, http.StatusOK, page), nil
		})

		var group sync.WaitGroup
		for range 2 {
			group.Go(func() {
				if _, err := client.Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 2); err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			})
		}
		group.Wait()

		lock.Lock()
		defer lock.Unlock()

		slices.SortFunc(sent, time.Time.Compare)
		if len(sent) != 4 {
			t.Fatalf("expected two pages of each search, got %d requests", len(sent))
		}
		for index := 1; index < len(sent); index++ {
			if gap := sent[index].Sub(sent[index-1]); gap < shodan_config.DefaultRequestInterval {
				t.Errorf("expected the requests a second apart, got %v between requests %d and %d", gap, index-1, index)
			}
		}
	})
}

// TestSearchRetriesARefusalForComingTooSoon holds that a 429, which the key's other users can cause
// whatever this client's pace, is waited out and asked again.
func TestSearchRetriesARefusalForComingTooSoon(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var (
			lock sync.Mutex
			sent []time.Time
		)
		client := bubbleClient(func(request *http.Request) (*http.Response, error) {
			lock.Lock()
			defer lock.Unlock()

			sent = append(sent, time.Now())
			if len(sent) == 1 {
				return answer(request, http.StatusTooManyRequests, `{"error": "Rate limit reached"}`), nil
			}

			return answer(request, http.StatusOK, `{"matches": [], "total": 0}`), nil
		})

		result, err := client.Search(t.Context(), NetworkQuery("192.0.2.0/24"), testKey, 1)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil || result.Pages != 1 {
			t.Errorf("expected one page counted for the page asked twice, got %+v", result)
		}

		lock.Lock()
		defer lock.Unlock()

		if len(sent) != 2 || sent[1].Sub(sent[0]) < RetryBaseDelay {
			t.Errorf("expected the page asked again after %v, got the requests at %v", RetryBaseDelay, sent)
		}
	})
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
