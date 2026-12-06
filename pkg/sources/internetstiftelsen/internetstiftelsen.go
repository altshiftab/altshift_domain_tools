// Package internetstiftelsen queries the domain search that Internetstiftelsen, the registry for .se
// and .nu, runs on its own site: who holds a domain, and which domains an organisation number holds.
//
// It is the one reverse search here that rests on an identifier rather than on a name or an address.
// The registry publishes a holder that is an organisation under its organisation number, and answers
// a search by that number with every domain the number holds, so what comes back is held by exactly
// the party that holds the domain searched from -- not by one whose name happens to contain the same
// word. A holder that is a private person is published with neither a name nor a number, and there is
// nothing to search from.
//
// The endpoints are the ones the search page calls, read off the page rather than documented. They
// take a Friendly Captcha solution, which the registry does not check at present: the page runs with
// the captcha switched off and sends an empty one, and so does this. Should the registry switch it
// on, every call fails with ErrCaptchaRequired rather than with an answer that looks empty.
package internetstiftelsen

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen/internetstiftelsen_config"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
	altshiftHttpUtils "github.com/altshiftab/utils_go/pkg/http/utils"
)

const Domain = "internetstiftelsen.se"

var defaultBaseUrl = &url.URL{
	Scheme: "https",
	Host:   Domain,
}

// The paths the two searches are served at.
const (
	DomainSearchPath = "/wp-json/iis/v1/domain-search"
	ReverseWhoisPath = "/wp-json/iis/v1/reverse-whois"
)

// ContentType is what the endpoints take and answer with.
const ContentType = "application/json"

// MaximumErrorMessageBytes bounds how much of an unreadable error body is carried into the error.
// Enough to see what happened, not so much that a proxy's HTML page becomes the message.
const MaximumErrorMessageBytes = 512

// The kinds of holder the registry distinguishes. Only an organisation is published with a name and
// a number.
const (
	HolderTypeOrganization = "organization"
	HolderTypePerson       = "person"
)

// The codes the registry names its refusals by.
const (
	CodeNotFound                  = "not_found"
	CodeCaptchaFailed             = "captcha_failed"
	CodeNotOrganization           = "not_organization"
	CodeInvalidDomain             = "invalid_domain"
	CodeInvalidOrganizationNumber = "invalid_orgno"
	// The two WordPress itself answers with, for a body that leaves out a parameter or sends one of
	// the wrong type.
	CodeMissingParameter = "rest_missing_callback_param"
	CodeInvalidParameter = "rest_invalid_param"
)

var (
	// ErrNotFound is a domain the registry does not hold. It is an answer rather than a fault: there
	// is no holder to search from.
	ErrNotFound = errors.New("not found")
	// ErrCaptchaRequired is the registry checking the captcha solution, which it does not do at
	// present. It will not clear by retrying: the search has to be solved in a browser.
	ErrCaptchaRequired = errors.New("captcha required")
	// ErrNotOrganization is a number the registry will not search by because it is not an
	// organisation's -- a Swedish personal identity number, which a sole trader's is.
	ErrNotOrganization = errors.New("not an organization")
	// ErrInvalidRequest is the registry rejecting what it was asked: a name that is not under its
	// top-level domains, a number it cannot read, or a body missing a parameter. Asking again does
	// not fix it.
	ErrInvalidRequest = errors.New("invalid request")
	// ErrMalformedOrganizationNumber is an organisation number not written the way the registry
	// writes one.
	ErrMalformedOrganizationNumber = errors.New("malformed organization number")
)

// ResponseError is the registry's own account of a refusal.
type ResponseError struct {
	StatusCode int
	Code       string
	Message    string
}

func (responseError *ResponseError) Error() string {
	if responseError.Message == "" {
		return fmt.Sprintf("the registry answered %d", responseError.StatusCode)
	}

	if responseError.Code == "" {
		return fmt.Sprintf("the registry answered %d: %s", responseError.StatusCode, responseError.Message)
	}

	return fmt.Sprintf(
		"the registry answered %d: %s (%s)",
		responseError.StatusCode,
		responseError.Message,
		responseError.Code,
	)
}

// Unwrap sorts the refusal into the kinds worth acting on differently. A code this does not know is
// wrapped by nothing, and is the error it already is.
func (responseError *ResponseError) Unwrap() error {
	switch responseError.Code {
	case CodeNotFound:
		return ErrNotFound
	case CodeCaptchaFailed:
		return ErrCaptchaRequired
	case CodeNotOrganization:
		return ErrNotOrganization
	case CodeInvalidDomain, CodeInvalidOrganizationNumber, CodeMissingParameter, CodeInvalidParameter:
		return ErrInvalidRequest
	}

	return nil
}

// errorResponse is the shape WordPress answers a refusal in.
type errorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// newResponseError reads what the registry said about a refusal, falling back to the body itself
// where it said it in a shape this does not know -- a proxy's error page, say.
func newResponseError(statusCode int, body []byte) *ResponseError {
	responseError := &ResponseError{StatusCode: statusCode}

	var reported errorResponse
	if err := json.Unmarshal(body, &reported); err == nil {
		responseError.Code = reported.Code
		responseError.Message = reported.Message
	}

	if responseError.Message == "" {
		message := strings.TrimSpace(string(body))
		if len(message) > MaximumErrorMessageBytes {
			message = message[:MaximumErrorMessageBytes]
		}
		responseError.Message = message
	}

	return responseError
}

// topLevelDomains are the ones the registry runs, and the only ones its search answers for.
var topLevelDomains = []string{"se", "nu"}

// Covers reports whether the registry holds names under the domain's top-level domain, which is
// whether its search can say anything about it.
func Covers(domainName string) bool {
	name := strings.ToLower(strings.TrimSuffix(domainName, "."))

	index := strings.LastIndexByte(name, '.')
	if index <= 0 {
		return false
	}

	return slices.Contains(topLevelDomains, name[index+1:])
}

// OrganizationNumber is a holder's identifier as the registry writes it: the country whose register
// issued it, and the number that register gave -- "[SE]802405-0190". The country is part of the
// identifier, because two countries' registers may well give out the same number.
type OrganizationNumber struct {
	Country string `json:"country"`
	Number  string `json:"number"`
}

// String writes the number the way the registry does.
func (organizationNumber *OrganizationNumber) String() string {
	if organizationNumber == nil {
		return ""
	}

	return "[" + organizationNumber.Country + "]" + organizationNumber.Number
}

// ParseOrganizationNumber reads a number written the way the registry writes one: a two-letter
// country in brackets, then the number.
func ParseOrganizationNumber(value string) (*OrganizationNumber, error) {
	rest, ok := strings.CutPrefix(value, "[")
	if !ok {
		return nil, altshiftErrors.NewWithTrace(ErrMalformedOrganizationNumber, value)
	}

	country, number, ok := strings.Cut(rest, "]")
	if !ok {
		return nil, altshiftErrors.NewWithTrace(ErrMalformedOrganizationNumber, value)
	}

	if len(country) != 2 || strings.ContainsFunc(country, func(letter rune) bool { return letter < 'A' || letter > 'Z' }) {
		return nil, altshiftErrors.NewWithTrace(ErrMalformedOrganizationNumber, value)
	}

	number = strings.TrimSpace(number)
	if number == "" {
		return nil, altshiftErrors.NewWithTrace(ErrMalformedOrganizationNumber, value)
	}

	return &OrganizationNumber{Country: country, Number: number}, nil
}

// Registrar is the registrar a domain is registered through.
type Registrar struct {
	Name string `json:"name"`
	Url  string `json:"url,omitzero"`
}

// Holder is who the registry says holds a domain.
type Holder struct {
	// Type is HolderTypeOrganization or HolderTypePerson.
	Type    string `json:"type"`
	Country string `json:"country,omitzero"`
	// Organization and OrganizationNumber are empty for a person, whom the registry does not name.
	Organization       string `json:"organization,omitzero"`
	OrganizationNumber string `json:"organization_number,omitzero"`
}

// Number is the holder's organisation number, or nil for a holder published without one.
func (holder *Holder) Number() (*OrganizationNumber, error) {
	if holder == nil || holder.OrganizationNumber == "" {
		return nil, nil
	}

	organizationNumber, err := ParseOrganizationNumber(holder.OrganizationNumber)
	if err != nil {
		return nil, fmt.Errorf("parse organization number: %w", err)
	}

	return organizationNumber, nil
}

// DomainResponse is what the registry says about one domain.
//
// It is the part of the answer this library reads, not all of it: the registry also reports the
// domain's dates, its statuses and its DNSSEC state.
type DomainResponse struct {
	Domain string `json:"domain"`
	// Ascii is the name in the form the DNS carries it, which differs from Domain for an
	// internationalised name.
	Ascii       string     `json:"ascii,omitzero"`
	State       string     `json:"state,omitzero"`
	NameServers []string   `json:"name_servers,omitzero"`
	Registrar   *Registrar `json:"registrar,omitzero"`
	Holder      *Holder    `json:"holder,omitzero"`
}

// HeldDomain is one domain an organisation number holds.
type HeldDomain struct {
	// Name is the form the DNS carries, DisplayName the form a person reads: they differ for an
	// internationalised name, "xn--domnhanterare-dfb.se" against "domänhanterare.se".
	Name         string `json:"name"`
	DisplayName  string `json:"display_name,omitzero"`
	RegistryLock bool   `json:"registry_lock,omitzero"`
	Dnssec       bool   `json:"dnssec,omitzero"`
}

// RegistrarDomains are the domains an organisation number holds through one registrar.
type RegistrarDomains struct {
	Name    string        `json:"name"`
	Url     string        `json:"url,omitzero"`
	Domains []*HeldDomain `json:"domains,omitzero"`
}

// OrganizationNumberResponse is every domain an organisation number holds, grouped by registrar.
type OrganizationNumberResponse struct {
	OrganizationNumber string `json:"orgno"`
	// Total is how many domains the number holds, and Truncated whether fewer than that are listed.
	// The registry pages nothing, so a truncated answer is all of it there is to read.
	Total      int                 `json:"total"`
	Truncated  bool                `json:"truncated,omitzero"`
	Registrars []*RegistrarDomains `json:"registrars,omitzero"`
}

// Names is every domain the response lists, under whichever registrar, in the form the DNS carries
// it: distinct, lowercase, and sorted.
func (response *OrganizationNumberResponse) Names() []string {
	if response == nil {
		return nil
	}

	names := make(map[string]struct{})

	for _, registrar := range response.Registrars {
		if registrar == nil {
			continue
		}

		for _, domain := range registrar.Domains {
			if domain == nil {
				continue
			}

			if name := strings.ToLower(strings.TrimSpace(domain.Name)); name != "" {
				names[name] = struct{}{}
			}
		}
	}

	return slices.Sorted(maps.Keys(names))
}

// domainSearchRequest asks who holds a domain.
//
// Solution carries no omitzero: the endpoint refuses a body that leaves it out, however empty it is.
type domainSearchRequest struct {
	Domain   string `json:"domain"`
	Solution string `json:"solution"`
}

// reverseWhoisRequest asks which domains an organisation number holds. The number goes without its
// country, which travels beside it.
type reverseWhoisRequest struct {
	OrganizationNumber string `json:"orgno"`
	Country            string `json:"country"`
	Solution           string `json:"solution"`
}

type Client struct {
	baseUrl *url.URL
	config  *internetstiftelsen_config.Config
}

func NewClient(options ...internetstiftelsen_config.Option) *Client {
	config := internetstiftelsen_config.New(options...)

	baseUrl := config.BaseUrl
	if baseUrl == nil {
		baseUrl = defaultBaseUrl
	}
	clientUrl := *baseUrl

	return &Client{baseUrl: &clientUrl, config: config}
}

// post sends one search and reads its answer into response.
func (client *Client) post(
	ctx context.Context,
	path string,
	request any,
	response any,
	options []fetch_config.Option,
) error {
	requestUrl := *client.baseUrl
	requestUrl.Path = path
	requestUrlString := requestUrl.String()

	requestBody, err := json.Marshal(request)
	if err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (request): %w", err))
	}

	// slices.Concat rather than append: the client's options are shared by every call, and appending
	// into that slice's spare capacity would have concurrent calls overwrite one another's.
	//
	// The headers go first, so that a caller's own override them; what the client must control to
	// do its job goes last.
	fetchOptions := slices.Concat(
		[]fetch_config.Option{
			fetch_config.WithHeaders(map[string]string{"Content-Type": ContentType, "Accept": ContentType}),
		},
		client.config.FetchOptions,
		options,
		[]fetch_config.Option{
			fetch_config.WithMethod(http.MethodPost),
			fetch_config.WithBody(requestBody),
			// The status is judged here rather than by the fetch, so that the body naming the
			// refusal is read instead of thrown away with it.
			fetch_config.WithSkipErrorOnStatus(true),
		},
	)

	httpResponse, responseBody, err := altshiftHttpUtils.Fetch(ctx, requestUrlString, fetchOptions...)
	if err != nil {
		return altshiftErrors.New(fmt.Errorf("fetch: %w", err), requestUrlString)
	}
	if httpResponse == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("http response"), requestUrlString)
	}

	if httpResponse.StatusCode < http.StatusOK || httpResponse.StatusCode >= http.StatusMultipleChoices {
		return altshiftErrors.NewWithTrace(
			newResponseError(httpResponse.StatusCode, responseBody),
			requestUrlString,
		)
	}

	if len(bytes.TrimSpace(responseBody)) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("response body"), requestUrlString)
	}

	if err := json.Unmarshal(responseBody, response); err != nil {
		return altshiftErrors.NewWithTrace(
			fmt.Errorf("json unmarshal (response body): %w", err),
			responseBody,
		)
	}

	return nil
}

// QueryDomain asks the registry about one domain, which is how its holder is found. A domain the
// registry does not hold fails with an error wrapping ErrNotFound.
func (client *Client) QueryDomain(
	ctx context.Context,
	domainName string,
	options ...fetch_config.Option,
) (*DomainResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if client == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("client"))
	}

	if domainName == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("domain name"))
	}

	var response DomainResponse
	if err := client.post(ctx, DomainSearchPath, &domainSearchRequest{Domain: domainName}, &response, options); err != nil {
		return nil, fmt.Errorf("post (domain search): %w", err)
	}

	return &response, nil
}

// QueryOrganizationNumber asks the registry which domains an organisation number holds.
func (client *Client) QueryOrganizationNumber(
	ctx context.Context,
	organizationNumber *OrganizationNumber,
	options ...fetch_config.Option,
) (*OrganizationNumberResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if client == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("client"))
	}

	if organizationNumber == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("organization number"))
	}

	request := &reverseWhoisRequest{
		OrganizationNumber: organizationNumber.Number,
		Country:            organizationNumber.Country,
	}

	var response OrganizationNumberResponse
	if err := client.post(ctx, ReverseWhoisPath, request, &response, options); err != nil {
		return nil, fmt.Errorf("post (reverse whois): %w", err)
	}

	return &response, nil
}
