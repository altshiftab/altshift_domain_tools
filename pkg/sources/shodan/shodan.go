// Package shodan reads what Shodan's crawlers have seen in a network: for each service they found,
// the names its address is known by and the certificate it presented.
//
// Nothing is scanned on request. The host search answers from what the crawlers already found, so a
// search costs a query credit rather than a scan, and an address Shodan never found a service on is
// not in the answer at all.
//
// The API takes its key in the query string and nowhere else, so every URL this package builds
// carries it. A failed request's error quotes its URL -- net/http's does -- so the key is cut out of
// the error before it is returned, and kept out of the values the errors here carry.
package shodan

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan/shodan_config"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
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

// PageSize is how many banners a page of a search holds. It is Shodan's, not ours: the API pages
// at a hundred, and each page of a search with a filter spends a query credit.
const PageSize = 100

// maxErrorMessageBytes bounds how much of a refusal's body an error quotes. The API refuses a key
// with a page of HTML rather than a sentence.
const maxErrorMessageBytes = 256

// ErrInvalidKey is the API refusing the key it was given, which it answers with a 401. Every
// further search with the key is refused the same way.
var ErrInvalidKey = errors.New("invalid key")

// ResponseError is a search the API refused, with what it said about why.
type ResponseError struct {
	StatusCode int
	Message    string
}

func (responseError *ResponseError) Error() string {
	if responseError.Message == "" {
		return fmt.Sprintf("the api answered %d", responseError.StatusCode)
	}

	return fmt.Sprintf("the api answered %d: %s", responseError.StatusCode, responseError.Message)
}

// Unwrap sorts out the refusal worth acting on differently: a refused key. Any other is the error
// it already is.
func (responseError *ResponseError) Unwrap() error {
	if responseError.StatusCode == http.StatusUnauthorized {
		return ErrInvalidKey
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
	// names that resolve to it.
	Hostnames []string `json:"hostnames,omitzero"`
	Ssl       *Ssl     `json:"ssl,omitzero"`
}

// CertificateNames are the names on the certificate the service presented: its subject alternative
// names, and its common name where that reads as a host name. A wildcard is given as the name under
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
		for _, name := range append(slices.Clone(certificate.DNSNames), certificate.Subject.CommonName) {
			name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			name = strings.TrimPrefix(name, "*.")

			// A common name is free text, and is often a product's name or an address rather than a
			// host's: only a dotted name without spaces is one.
			if name == "" || strings.ContainsAny(name, " /:*") || !strings.Contains(name, ".") {
				continue
			}

			names = append(names, name)
		}

		slices.Sort(names)

		return slices.Compact(names)
	}

	return nil
}

// SearchResult is what a search read, and how many banners matched it in all. The two differ where
// the page limit stopped the reading.
type SearchResult struct {
	Banners []*Banner
	Total   int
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

// requestUrl builds the URL of one page of a search.
func (client *Client) requestUrl(query url.Values) string {
	requestUrl := *client.baseUrl
	requestUrl.Path = HostSearchPath
	requestUrl.RawQuery = query.Encode()

	return requestUrl.String()
}

// withoutKey keeps the key out of an error that quotes the URL it was sent to.
//
// It answers with a fresh error rather than rewriting the URL in the one it was given: every layer
// that wrapped the request's error wrote out its message as it did, key and all, so a URL changed
// underneath them would change nothing a log shows. The cause is kept, so a cancelled or timed-out
// request still reads as one. An error with no URL in it is returned as it is.
func withoutKey(err error, redactedUrl string) error {
	if urlError, ok := errors.AsType[*url.Error](err); ok {
		return &url.Error{Op: urlError.Op, URL: redactedUrl, Err: urlError.Err}
	}

	return err
}

// responseMessage is what a refusal says, read from the API's JSON where it wrote some, and from the
// body itself otherwise.
func responseMessage(body []byte) string {
	var reported struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &reported); err == nil && reported.Error != "" {
		return reported.Error
	}

	message := string(bytes.TrimSpace(body))
	if len(message) > maxErrorMessageBytes {
		message = message[:maxErrorMessageBytes]
	}

	return message
}

// Search reads the banners matching the query, a page at a time, until the matches run out or
// maxPages pages have been read. Each page spends a query credit; a limit below one reads one page.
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

	fetchOptions := slices.Concat(
		client.config.FetchOptions,
		options,
		[]fetch_config.Option{
			fetch_config.WithMethod(http.MethodGet),
			// The status is judged here rather than by the fetch, so that a refusal's body is read
			// for what the API said rather than thrown away with it.
			fetch_config.WithSkipErrorOnStatus(true),
		},
	)

	result := &SearchResult{}

	for page := 1; page <= max(maxPages, 1); page++ {
		values := url.Values{"query": []string{query}, "page": []string{strconv.Itoa(page)}}
		redactedUrl := client.requestUrl(values)
		values.Set("key", apiKey)

		httpResponse, responseBody, err := altshiftHttpUtils.Fetch(ctx, client.requestUrl(values), fetchOptions...)
		if err != nil {
			return nil, altshiftErrors.New(fmt.Errorf("fetch: %w", withoutKey(err, redactedUrl)), query, page)
		}
		if httpResponse == nil {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("http response"), query, page)
		}

		if httpResponse.StatusCode < http.StatusOK || httpResponse.StatusCode >= http.StatusMultipleChoices {
			return nil, altshiftErrors.NewWithTrace(
				&ResponseError{StatusCode: httpResponse.StatusCode, Message: responseMessage(responseBody)},
				query,
				page,
			)
		}

		var response searchResponse
		if err := json.Unmarshal(responseBody, &response); err != nil {
			return nil, altshiftErrors.NewWithTrace(fmt.Errorf("json unmarshal (response body): %w", err), query, page)
		}

		if response.Error != "" {
			return nil, altshiftErrors.NewWithTrace(
				&ResponseError{StatusCode: httpResponse.StatusCode, Message: response.Error},
				query,
				page,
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
