// Package shodan reads what Shodan's crawlers have seen in a network: for each service they found,
// the names its address is known by and the certificate it presented.
//
// Nothing is scanned on request. The host search answers from what the crawlers already found, so a
// search costs a query credit rather than a scan, and an address Shodan never found a service on is
// not in the answer at all.
//
// The API takes its key in the query string and nowhere else. A request carrying it there would have
// it in every error and log line that quotes the request -- net/http's errors quote the URL, and a
// fetch's error carries the request whole -- so the requests this package builds carry no key, and
// it is added on the way out, by the client's transport, to the requests for the API's own host. It
// is on the wire and nowhere a caller can see.
package shodan

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan/shodan_config"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config/retry_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config/retry_config/response_checker"
	altshiftHttpUtils "github.com/altshiftab/utils_go/pkg/http/utils"
)

// Domain is the public Shodan API.
const Domain = "api.shodan.io"

var defaultBaseUrl = &url.URL{
	Scheme: "https",
	Host:   Domain,
}

// HostSearchPath is the path the host search is served at.
const HostSearchPath = "/shodan/host/search"

// KeyParameter is the query parameter the API reads its key from.
const KeyParameter = "key"

// PageSize is how many banners a page of a search holds. It is Shodan's, not ours: the API pages
// at a hundred, and each page of a search with a filter spends a query credit.
const PageSize = 100

// RetryCount is how many times a page is asked for again after a 429, a server error or a request
// that failed without timing out.
const RetryCount = 2

// RetryBaseDelay is the wait before the first retry, doubled for each after it: longer than the
// second the API wants between two requests, so that a retry is not refused for coming too soon.
const RetryBaseDelay = 2 * time.Second

// MaximumRetryWait bounds a wait between retries, and gives up on a page the API asks to be left
// alone for longer.
const MaximumRetryWait = 30 * time.Second

// maxErrorMessageBytes bounds how much of a refusal's body an error quotes. The API refuses a key
// with a page of HTML rather than a sentence.
const maxErrorMessageBytes = 256

// maxHostNameBytes and maxLabelBytes are DNS's limits on a name and on one label of it.
const (
	maxHostNameBytes = 253
	maxLabelBytes    = 63
)

// ErrRefused is the API refusing the key's searches: a key it does not know, or one whose plan or
// credits do not cover the search. Every further search with the key is refused the same way, until
// the plan changes or the credits come back.
var ErrRefused = errors.New("the api refused the key")

// ErrInvalidKey is the refusal of a key the API does not know, which it answers with a 401 and a
// page of HTML rather than a word of its own. It is an ErrRefused.
var ErrInvalidKey = fmt.Errorf("%w: invalid key", ErrRefused)

// ResponseError is a search the API refused, with what it said about why.
type ResponseError struct {
	StatusCode int
	Message    string
	// Reported is whether the message is the API's own, read from the error it reports in JSON,
	// rather than whatever else the body held.
	Reported bool
}

func (responseError *ResponseError) Error() string {
	if responseError.Message == "" {
		return fmt.Sprintf("the api answered %d", responseError.StatusCode)
	}

	return fmt.Sprintf("the api answered %d: %s", responseError.StatusCode, responseError.Message)
}

// Unwrap sorts out the refusals worth acting on differently: the key refused, which a 401 or a 403
// is. A 401 with no word of the API's own is a key it does not know; one with a word, as a 403, is a
// key it knows refused this search -- its plan, its credits. Any other is the error it already is.
func (responseError *ResponseError) Unwrap() error {
	switch responseError.StatusCode {
	case http.StatusUnauthorized:
		if !responseError.Reported {
			return ErrInvalidKey
		}

		return ErrRefused
	case http.StatusForbidden:
		return ErrRefused
	}

	return nil
}

// Ssl is what a service said when spoken to over TLS.
type Ssl struct {
	// Chain is the certificates the service presented, in PEM, its own first.
	Chain []string `json:"chain,omitzero"`
}

// Banner is one service on one address, as the host search answers: there is one per port rather
// than one per address.
type Banner struct {
	IpString  string `json:"ip_str,omitzero"`
	Port      int    `json:"port,omitzero"`
	Transport string `json:"transport,omitzero"`
	// Hostnames are the names Shodan knows the address by. They are not only its reverse DNS, as
	// the API's own description of the field has it: an address serving forty sites lists the forty
	// names that resolve to it, and a service presenting a certificate has the names on it here as
	// well.
	Hostnames []string `json:"hostnames,omitzero"`
	Ssl       *Ssl     `json:"ssl,omitzero"`
}

// hostName is a name as a host is known by -- lowercased, and without the dot that ends a fully
// qualified one -- or "" where the text names no host: an address, a name of one label, or free
// text such as a certificate's common name often is (a product's name, an e-mail address, a
// distinguished name).
func hostName(text string) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(text), "."))
	if name == "" || len(name) > maxHostNameBytes || !strings.Contains(name, ".") {
		return ""
	}

	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}

	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > maxLabelBytes {
			return ""
		}

		for _, character := range label {
			isLetter := character >= 'a' && character <= 'z'
			isDigit := character >= '0' && character <= '9'
			if !isLetter && !isDigit && character != '-' && character != '_' {
				return ""
			}
		}
	}

	return name
}

// Names are the names Shodan knows the service's address by, as hostName reads them, distinct and in
// order.
func (banner *Banner) Names() []string {
	if banner == nil {
		return nil
	}

	names := make([]string, 0, len(banner.Hostnames))
	for _, text := range banner.Hostnames {
		if name := hostName(text); name != "" {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	return slices.Compact(names)
}

// CertificateNames are the names on the certificate the service presented: its subject alternative
// names, and its common name where that reads as a host's name. A wildcard is given as the name under
// it, which is the part that says whose it is.
//
// The service's own certificate is the first in the chain that is not a certificate authority's; a
// chain holding none, or none that parses, names nothing.
func (banner *Banner) CertificateNames() []string {
	if banner == nil || banner.Ssl == nil {
		return nil
	}

	for _, encoded := range banner.Ssl.Chain {
		block, _ := pem.Decode([]byte(encoded))
		if block == nil || block.Type != "CERTIFICATE" {
			continue
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || certificate.IsCA {
			continue
		}

		names := make([]string, 0, len(certificate.DNSNames)+1)
		for _, text := range append(slices.Clone(certificate.DNSNames), certificate.Subject.CommonName) {
			if name := hostName(strings.TrimPrefix(strings.TrimSpace(text), "*.")); name != "" {
				names = append(names, name)
			}
		}

		slices.Sort(names)

		return slices.Compact(names)
	}

	return nil
}

// SearchResult is what a search read: the banners, how many matched the query in all, and how many
// pages were asked for. The banners and the total differ where the page limit stopped the reading.
type SearchResult struct {
	Banners []*Banner
	Total   int
	// Pages counts the pages asked for, the one a failure stopped at among them: what a caller
	// keeping to a budget of query credits charges the search.
	Pages int
}

// searchResponse is one page of a host search.
type searchResponse struct {
	Matches []*Banner `json:"matches,omitzero"`
	Total   int       `json:"total,omitzero"`
	// Error is how the API reports a refusal with a 200, which it does for a filter the plan does not
	// allow.
	Error string `json:"error,omitzero"`
}

type Client struct {
	baseUrl *url.URL
	config  *shodan_config.Config

	lock sync.Mutex
	// next is the earliest the client's next request may go.
	next time.Time
}

func NewClient(options ...shodan_config.Option) *Client {
	config := shodan_config.New(options...)

	baseUrl := config.BaseUrl
	if baseUrl == nil {
		baseUrl = defaultBaseUrl
	}
	clientUrl := *baseUrl

	return &Client{baseUrl: &clientUrl, config: config}
}

// NetworkQuery is the search for everything Shodan has seen in a network.
func NetworkQuery(network string) string {
	return "net:" + network
}

// requestUrl builds the URL of one page of a search. It holds no key: the transport adds it.
func (client *Client) requestUrl(query string, page int) string {
	requestUrl := *client.baseUrl
	requestUrl.Path = HostSearchPath
	requestUrl.RawQuery = url.Values{"query": []string{query}, "page": []string{strconv.Itoa(page)}}.Encode()

	return requestUrl.String()
}

// keyTransport adds the key to the requests for the API's host, and to no other: a redirect
// elsewhere, or to plain HTTP, goes without it.
type keyTransport struct {
	base   http.RoundTripper
	scheme string
	host   string
	apiKey string
}

func (transport *keyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.URL.Scheme != transport.scheme || request.URL.Host != transport.host {
		return transport.base.RoundTrip(request)
	}

	keyed := request.Clone(request.Context())
	query := keyed.URL.Query()
	query.Set(KeyParameter, transport.apiKey)
	keyed.URL.RawQuery = query.Encode()

	response, err := transport.base.RoundTrip(keyed)
	if response != nil {
		// The response is to the request the caller made, not to the copy with the key, which the
		// caller is never to see.
		response.Request = request
	}

	return response, err
}

// keyedHttpClient is the HTTP client the fetch would use, its transport adding the key.
func (client *Client) keyedHttpClient(httpClient *http.Client, apiKey string) *http.Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	base := httpClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}

	keyed := *httpClient
	keyed.Transport = &keyTransport{
		base:   base,
		scheme: client.baseUrl.Scheme,
		host:   client.baseUrl.Host,
		apiKey: apiKey,
	}

	return &keyed
}

// wait holds a request back until the interval since the client's last one has passed. The client is
// the pace of every search through it, whichever goroutine asks: the API counts the key's requests,
// not a caller's.
func (client *Client) wait(ctx context.Context) error {
	interval := client.config.RequestInterval
	if interval <= 0 {
		return nil
	}

	client.lock.Lock()
	now := time.Now()
	at := now
	if client.next.After(now) {
		at = client.next
	}
	client.next = at.Add(interval)
	client.lock.Unlock()

	delay := at.Sub(now)
	if delay <= 0 {
		return nil
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("context done: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// isTimeout reports whether the error is a request running out of time, which asking again would
// only repeat.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	netError, ok := errors.AsType[net.Error](err)

	return ok && netError != nil && netError.Timeout()
}

// defaultRetryConfig retries a 429, a server error and a failed request, but not one that timed out.
// The pacing keeps the client's own requests apart; a 429 is the key's other users, which the client
// does not see.
func defaultRetryConfig() *retry_config.Config {
	return retry_config.New(
		retry_config.WithCount(RetryCount),
		retry_config.WithBaseDelay(RetryBaseDelay),
		retry_config.WithMaximumWaitTime(MaximumRetryWait),
		retry_config.WithResponseChecker(response_checker.New(
			func(response *http.Response, _ []byte, err error) bool {
				if response != nil {
					return response.StatusCode == http.StatusTooManyRequests ||
						response.StatusCode >= http.StatusInternalServerError
				}

				return err != nil && !isTimeout(err)
			},
		)),
	)
}

// responseMessage is what a refusal says, read from the API's JSON where it wrote some, and from the
// body itself otherwise; the second value is whether it was the former.
func responseMessage(body []byte) (string, bool) {
	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &response); err == nil && response.Error != "" {
		return response.Error, true
	}

	message := string(bytes.TrimSpace(body))
	if len(message) > maxErrorMessageBytes {
		message = message[:maxErrorMessageBytes]
	}

	return message, false
}

// Search reads the banners matching the query, a page at a time, until the matches run out or
// maxPages pages have been read. Each page spends a query credit; a limit below one reads one page.
//
// A failure comes back with what the pages before it read, and with the page it stopped at counted
// among the pages asked for.
func (client *Client) Search(
	ctx context.Context,
	query string,
	apiKey string,
	maxPages int,
	options ...fetch_config.Option,
) (*SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if client == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("client"))
	}

	if query == "" {
		return nil, nil
	}

	if apiKey == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("api key"))
	}

	// Retries first, so that a caller's own retry policy replaces them.
	fetchOptions := slices.Concat(
		[]fetch_config.Option{fetch_config.WithRetryConfig(defaultRetryConfig())},
		client.config.FetchOptions,
		options,
		[]fetch_config.Option{
			fetch_config.WithMethod(http.MethodGet),
			// The status is judged here rather than by the fetch, so that a refusal's body is read
			// for what the API said rather than thrown away with it.
			fetch_config.WithSkipErrorOnStatus(true),
		},
	)
	// Last, so that whichever client the options chose is the one that sends the key.
	fetchOptions = append(
		fetchOptions,
		fetch_config.WithHttpClient(client.keyedHttpClient(fetch_config.New(fetchOptions...).HttpClient, apiKey)),
	)

	result := &SearchResult{}

	for page := 1; page <= max(maxPages, 1); page++ {
		if err := client.wait(ctx); err != nil {
			return result, fmt.Errorf("wait: %w", err)
		}

		result.Pages++

		requestUrl := client.requestUrl(query, page)

		httpResponse, responseBody, err := altshiftHttpUtils.Fetch(ctx, requestUrl, fetchOptions...)
		if err != nil {
			return result, altshiftErrors.New(fmt.Errorf("fetch: %w", err), requestUrl)
		}
		if httpResponse == nil {
			return result, altshiftErrors.NewWithTrace(nil_error.New("http response"), requestUrl)
		}

		if httpResponse.StatusCode < http.StatusOK || httpResponse.StatusCode >= http.StatusMultipleChoices {
			message, reported := responseMessage(responseBody)

			return result, altshiftErrors.NewWithTrace(
				&ResponseError{StatusCode: httpResponse.StatusCode, Message: message, Reported: reported},
				requestUrl,
			)
		}

		var response searchResponse
		if err := json.Unmarshal(responseBody, &response); err != nil {
			return result, altshiftErrors.NewWithTrace(fmt.Errorf("json unmarshal (response body): %w", err), requestUrl)
		}

		if response.Error != "" {
			return result, altshiftErrors.NewWithTrace(
				&ResponseError{StatusCode: httpResponse.StatusCode, Message: response.Error, Reported: true},
				requestUrl,
			)
		}

		result.Banners = append(result.Banners, response.Matches...)
		result.Total = response.Total

		// The last page is a short one. Reading on would spend a credit to be told the same.
		if len(response.Matches) < PageSize || len(result.Banners) >= response.Total {
			break
		}
	}

	return result, nil
}
