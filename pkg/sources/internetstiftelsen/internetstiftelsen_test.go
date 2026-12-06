package internetstiftelsen

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen/internetstiftelsen_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// The answers below are the registry's own, with the names swapped for example ones: the nulls, the
// trailing space on the organisation's name, and the fields whose type differs between the two
// endpoints -- dnssec and registry_lock are strings in one and booleans in the other -- are all as
// the live service sends them, so that a decode which only works on a tidier answer fails here.
const (
	organizationDomainBody = `{"domain":"example.se","ascii":"example.se","quarantine":false,"state":"active",` +
		`"statuses":["ok"],"created":"2005-09-13","modified":"2026-10-02","expires":"2031-09-13",` +
		`"deactivation":null,"transferred":"2019-01-28","deletion":null,"release":null,` +
		`"name_servers":["ns1.example.net","ns2.example.net"],"dnssec":"signed delegation",` +
		`"registry_lock":"unlocked","registrar":{"name":"Example Registrar","url":""},` +
		`"holder":{"type":"organization","country":"SE","organization":"Example AB ",` +
		`"organization_number":"[SE]802405-0190","contact_created":"2020-06-22","contact_modified":null}}`

	personDomainBody = `{"domain":"example.nu","ascii":"example.nu","state":"active","dnssec":"unsigned delegation",` +
		`"registry_lock":"unlocked","registrar":{"name":"Example Registrar","url":"https://registrar.example"},` +
		`"holder":{"type":"person","country":"SE"}}`

	organizationNumberBody = `{"orgno":"[SE]802405-0190","total":4,"truncated":false,"registrars":[` +
		`{"name":"Example Registrar","url":"","domains":[` +
		`{"name":"example.se","display_name":"example.se","registry_lock":false,"dnssec":true},` +
		`{"name":"xn--exmple-cua.se","display_name":"exämple.se","registry_lock":false,"dnssec":true}]},` +
		`{"name":"Other Registrar","url":"https://other.example","domains":[` +
		`{"name":"example.nu","display_name":"example.nu","registry_lock":true,"dnssec":false},` +
		`{"name":"Example.se","display_name":"Example.se","registry_lock":false,"dnssec":false}]}]}`

	// What the registry answers where it lists fewer domains than the number holds.
	truncatedNumberBody = `{"orgno":"[NO]999999998","total":5,"truncated":true,"registrars":[` +
		`{"name":"Example Registrar","url":"","domains":[` +
		`{"name":"example-one.se","display_name":"example-one.se","registry_lock":false,"dnssec":true}]}]}`
)

// registry stands in for the two endpoints, refusing what the real ones refuse: a method other than
// POST, a body without the captcha solution, and a number sent with its country still on it.
type registry struct {
	// domains maps a domain to the body answering it; one missing is not registered.
	domains map[string]string
	// numbers maps "[country]number" to the body answering it.
	numbers map[string]string
	// refusals maps a domain or a "[country]number" to a status and a code to refuse it with.
	refusals map[string]*refusal
}

type refusal struct {
	status int
	code   string
}

func (registry *registry) refuse(writer http.ResponseWriter, status int, code string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, `{"code":"`+code+`","message":"refused","data":{"status":0}}`)
}

func (registry *registry) answer(writer http.ResponseWriter, body string) {
	writer.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(writer, body)
}

func (registry *registry) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		registry.refuse(writer, http.StatusNotFound, "rest_no_route")

		return
	}

	var body map[string]string
	data, err := io.ReadAll(request.Body)
	if err != nil || json.Unmarshal(data, &body) != nil {
		registry.refuse(writer, http.StatusBadRequest, CodeInvalidParameter)

		return
	}

	if _, ok := body["solution"]; !ok {
		registry.refuse(writer, http.StatusBadRequest, CodeMissingParameter)

		return
	}

	var key string
	var answers map[string]string

	switch request.URL.Path {
	case DomainSearchPath:
		key, answers = body["domain"], registry.domains
	case ReverseWhoisPath:
		// The number goes without its country; one sent with it is refused, as the registry does.
		if body["country"] == "" || len(body["orgno"]) > 0 && body["orgno"][0] == '[' {
			registry.refuse(writer, http.StatusBadRequest, CodeInvalidOrganizationNumber)

			return
		}
		key, answers = "["+body["country"]+"]"+body["orgno"], registry.numbers
	default:
		registry.refuse(writer, http.StatusNotFound, "rest_no_route")

		return
	}

	if refused, ok := registry.refusals[key]; ok {
		registry.refuse(writer, refused.status, refused.code)

		return
	}

	answer, ok := answers[key]
	if !ok {
		registry.refuse(writer, http.StatusNotFound, CodeNotFound)

		return
	}

	registry.answer(writer, answer)
}

// newTestClient builds a client against the stand-in, with retries off so that a refusal is seen at
// once rather than after the back-off.
func newTestClient(t *testing.T, handler http.Handler) *Client {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return NewClient(
		internetstiftelsen_config.WithBaseUrl(serverUrl),
		internetstiftelsen_config.WithFetchOptions(
			fetch_config.WithHttpClient(server.Client()),
			fetch_config.WithRetryConfig(nil),
		),
	)
}

func newRegistry() *registry {
	return &registry{
		domains: map[string]string{
			"example.se": organizationDomainBody,
			"example.nu": personDomainBody,
			"broken.se":  `{"domain":`,
			"empty.se":   ``,
		},
		numbers: map[string]string{
			"[SE]802405-0190": organizationNumberBody,
			"[NO]999999998":   truncatedNumberBody,
		},
		refusals: map[string]*refusal{
			"captcha.se":      {status: http.StatusForbidden, code: CodeCaptchaFailed},
			"example.com":     {status: http.StatusBadRequest, code: CodeInvalidDomain},
			"[SE]811218-9876": {status: http.StatusBadRequest, code: CodeNotOrganization},
		},
	}
}

func TestQueryDomain(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, newRegistry())

	testCases := []struct {
		name               string
		domain             string
		expectErr          error
		expectAnyErr       bool
		expectHolderType   string
		expectOrganization string
		expectNumber       *OrganizationNumber
		expectNameServers  []string
	}{
		{
			name:               "an organisation's domain names its holder and number",
			domain:             "example.se",
			expectHolderType:   HolderTypeOrganization,
			expectOrganization: "Example AB ",
			expectNumber:       &OrganizationNumber{Country: "SE", Number: "802405-0190"},
			expectNameServers:  []string{"ns1.example.net", "ns2.example.net"},
		},
		{
			// A person is published with neither a name nor a number, which is an answer and not a
			// fault: there is nothing to search from.
			name:             "a person's domain has no number",
			domain:           "example.nu",
			expectHolderType: HolderTypePerson,
		},
		{name: "a domain nobody holds is not found", domain: "unregistered.se", expectErr: ErrNotFound},
		{name: "a captcha being checked is told apart", domain: "captcha.se", expectErr: ErrCaptchaRequired},
		{name: "a name outside the registry is refused", domain: "example.com", expectErr: ErrInvalidRequest},
		{name: "an empty name is refused before asking", domain: "", expectAnyErr: true},
		{name: "a body that does not decode is an error", domain: "broken.se", expectAnyErr: true},
		{name: "an empty body is an error rather than nobody", domain: "empty.se", expectAnyErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			response, err := client.QueryDomain(t.Context(), testCase.domain)

			if testCase.expectErr != nil || testCase.expectAnyErr {
				if err == nil {
					t.Fatalf("%s: expected an error, got %+v", testCase.name, response)
				}
				if testCase.expectErr != nil && !errors.Is(err, testCase.expectErr) {
					t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expectErr, err)
				}

				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if response == nil || response.Holder == nil {
				t.Fatalf("%s: expected a holder, got %+v", testCase.name, response)
			}

			if response.Holder.Type != testCase.expectHolderType {
				t.Errorf("%s: expected the holder type %q, got %q", testCase.name, testCase.expectHolderType, response.Holder.Type)
			}
			if response.Holder.Organization != testCase.expectOrganization {
				t.Errorf(
					"%s: expected the organisation %q, got %q",
					testCase.name, testCase.expectOrganization, response.Holder.Organization,
				)
			}
			if !slices.Equal(response.NameServers, testCase.expectNameServers) {
				t.Errorf("%s: expected the nameservers %v, got %v", testCase.name, testCase.expectNameServers, response.NameServers)
			}

			number, err := response.Holder.Number()
			if err != nil {
				t.Fatalf("%s: unexpected error reading the number: %v", testCase.name, err)
			}
			switch {
			case testCase.expectNumber == nil && number != nil:
				t.Errorf("%s: expected no number, got %v", testCase.name, number)
			case testCase.expectNumber != nil && (number == nil || *number != *testCase.expectNumber):
				t.Errorf("%s: expected the number %v, got %v", testCase.name, testCase.expectNumber, number)
			}
		})
	}
}

func TestQueryOrganizationNumber(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, newRegistry())

	testCases := []struct {
		name            string
		number          *OrganizationNumber
		expectErr       error
		expectAnyErr    bool
		expectTotal     int
		expectTruncated bool
		expectNames     []string
	}{
		{
			// Across both registrars, in the form the DNS carries, and a name the registry lists twice
			// under different case is one domain.
			name:        "every registrar's domains are read",
			number:      &OrganizationNumber{Country: "SE", Number: "802405-0190"},
			expectTotal: 4,
			expectNames: []string{"example.nu", "example.se", "xn--exmple-cua.se"},
		},
		{
			// Read from the registry's own answer rather than from one the client's types wrote, so
			// that a wrong tag is not mirrored into the test.
			name:            "a truncated answer says so",
			number:          &OrganizationNumber{Country: "NO", Number: "999999998"},
			expectTotal:     5,
			expectTruncated: true,
			expectNames:     []string{"example-one.se"},
		},
		{
			name:      "a personal identity number is refused as one",
			number:    &OrganizationNumber{Country: "SE", Number: "811218-9876"},
			expectErr: ErrNotOrganization,
		},
		{
			name:      "a number nobody holds anything under is not found",
			number:    &OrganizationNumber{Country: "NO", Number: "999999999"},
			expectErr: ErrNotFound,
		},
		{name: "no number is refused before asking", number: nil, expectAnyErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			response, err := client.QueryOrganizationNumber(t.Context(), testCase.number)

			if testCase.expectErr != nil || testCase.expectAnyErr {
				if err == nil {
					t.Fatalf("%s: expected an error, got %+v", testCase.name, response)
				}
				if testCase.expectErr != nil && !errors.Is(err, testCase.expectErr) {
					t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expectErr, err)
				}

				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if response == nil {
				t.Fatalf("%s: expected a response, got nil", testCase.name)
			}

			if response.Total != testCase.expectTotal {
				t.Errorf("%s: expected the total %d, got %d", testCase.name, testCase.expectTotal, response.Total)
			}
			if response.Truncated != testCase.expectTruncated {
				t.Errorf("%s: expected truncated %t, got %t", testCase.name, testCase.expectTruncated, response.Truncated)
			}
			if names := response.Names(); !slices.Equal(names, testCase.expectNames) {
				t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expectNames, names)
			}
		})
	}
}

// TestRequestsCarryTheSolution holds the one thing about the requests the registry is strict on: a
// body without the solution is refused however empty the solution is, which the stand-in does too.
func TestRequestsCarryTheSolution(t *testing.T) {
	t.Parallel()

	var (
		mutex  sync.Mutex
		bodies [][]byte
	)
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		data, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("could not read the request: %v", err)
		}

		mutex.Lock()
		bodies = append(bodies, data)
		mutex.Unlock()

		if request.Header.Get("Content-Type") != ContentType {
			t.Errorf("expected the content type %q, got %q", ContentType, request.Header.Get("Content-Type"))
		}

		writer.Header().Set("Content-Type", ContentType)
		_, _ = io.WriteString(writer, `{"orgno":"[SE]802405-0190","total":0,"truncated":false,"registrars":[]}`)
	})

	client := newTestClient(t, handler)

	if _, err := client.QueryDomain(t.Context(), "example.se"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := client.QueryOrganizationNumber(t.Context(), &OrganizationNumber{Country: "SE", Number: "802405-0190"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	mutex.Lock()
	defer mutex.Unlock()

	expected := []string{
		`{"domain":"example.se","solution":""}`,
		`{"orgno":"802405-0190","country":"SE","solution":""}`,
	}
	if len(bodies) != len(expected) {
		t.Fatalf("expected %d requests, got %d", len(expected), len(bodies))
	}
	for index, body := range bodies {
		if string(body) != expected[index] {
			t.Errorf("expected the body %s, got %s", expected[index], body)
		}
	}
}

func TestResponseError(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		status        int
		body          string
		expectErr     error
		expectCode    string
		expectMessage string
	}{
		{
			name:          "the registry's own code and message are read",
			status:        http.StatusNotFound,
			body:          `{"code":"not_found","message":"Domain not registered","data":{"status":404}}`,
			expectErr:     ErrNotFound,
			expectCode:    CodeNotFound,
			expectMessage: "Domain not registered",
		},
		{
			name:          "a missing parameter is the request's fault",
			status:        http.StatusBadRequest,
			body:          `{"code":"rest_missing_callback_param","message":"En eller flera parametrar saknas: solution"}`,
			expectErr:     ErrInvalidRequest,
			expectCode:    CodeMissingParameter,
			expectMessage: "En eller flera parametrar saknas: solution",
		},
		{
			// A proxy in front of the site answers in HTML; the start of it is still worth seeing.
			name:          "a body in another shape becomes the message",
			status:        http.StatusBadGateway,
			body:          "  <html>bad gateway</html>  ",
			expectMessage: "<html>bad gateway</html>",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			responseError := newResponseError(testCase.status, []byte(testCase.body))

			if responseError.Code != testCase.expectCode {
				t.Errorf("%s: expected the code %q, got %q", testCase.name, testCase.expectCode, responseError.Code)
			}
			if responseError.Message != testCase.expectMessage {
				t.Errorf("%s: expected the message %q, got %q", testCase.name, testCase.expectMessage, responseError.Message)
			}

			unwrapped := responseError.Unwrap()
			if !errors.Is(unwrapped, testCase.expectErr) || (testCase.expectErr == nil && unwrapped != nil) {
				t.Errorf("%s: expected it to unwrap to %v, got %v", testCase.name, testCase.expectErr, unwrapped)
			}
			if responseError.Error() == "" {
				t.Errorf("%s: expected a message", testCase.name)
			}
		})
	}
}

func TestCovers(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		domain string
		expect bool
	}{
		{name: "a .se domain", domain: "example.se", expect: true},
		{name: "a .nu domain", domain: "example.nu", expect: true},
		{name: "a host under one", domain: "www.example.se", expect: true},
		{name: "case and the root's dot are no matter", domain: "Example.SE.", expect: true},
		{name: "another top-level domain", domain: "example.com", expect: false},
		{name: "a name ending in the letters alone", domain: "examplese", expect: false},
		{name: "the top-level domain itself", domain: "se", expect: false},
		{name: "a bare dot and label", domain: ".se", expect: false},
		{name: "nothing", domain: "", expect: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := Covers(testCase.domain); got != testCase.expect {
				t.Errorf("%s: expected %t, got %t", testCase.name, testCase.expect, got)
			}
		})
	}
}

func TestParseOrganizationNumber(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		value     string
		expect    *OrganizationNumber
		expectErr bool
	}{
		{name: "a Swedish number", value: "[SE]802405-0190", expect: &OrganizationNumber{Country: "SE", Number: "802405-0190"}},
		{name: "a foreign number", value: "[US]3582691", expect: &OrganizationNumber{Country: "US", Number: "3582691"}},
		{name: "surrounding space on the number", value: "[SE] 802405-0190 ", expect: &OrganizationNumber{Country: "SE", Number: "802405-0190"}},
		{name: "no country", value: "802405-0190", expectErr: true},
		{name: "an unclosed country", value: "[SE802405-0190", expectErr: true},
		{name: "a lowercase country", value: "[se]802405-0190", expectErr: true},
		{name: "a country with a digit", value: "[S1]802405-0190", expectErr: true},
		{name: "a three-letter country", value: "[SWE]802405-0190", expectErr: true},
		{name: "no number", value: "[SE]", expectErr: true},
		{name: "nothing", value: "", expectErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			number, err := ParseOrganizationNumber(testCase.value)
			if testCase.expectErr {
				if !errors.Is(err, ErrMalformedOrganizationNumber) {
					t.Errorf("%s: expected a malformed number, got %v and %v", testCase.name, number, err)
				}

				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if number == nil || *number != *testCase.expect {
				t.Fatalf("%s: expected %v, got %v", testCase.name, testCase.expect, number)
			}

			// Written back the way the registry writes it, which is what an inference names it by.
			if got := number.String(); got != "["+testCase.expect.Country+"]"+testCase.expect.Number {
				t.Errorf("%s: expected it written back, got %q", testCase.name, got)
			}
		})
	}
}

// TestNamesAndNumberOnNothing holds the nil receivers a caller is likely to hand them.
func TestNamesAndNumberOnNothing(t *testing.T) {
	t.Parallel()

	var response *OrganizationNumberResponse
	if names := response.Names(); names != nil {
		t.Errorf("expected no names from nothing, got %v", names)
	}

	var holder *Holder
	if number, err := holder.Number(); number != nil || err != nil {
		t.Errorf("expected no number and no error from nothing, got %v and %v", number, err)
	}

	malformed := &Holder{OrganizationNumber: "802405-0190"}
	if _, err := malformed.Number(); !errors.Is(err, ErrMalformedOrganizationNumber) {
		t.Errorf("expected a malformed number, got %v", err)
	}

	var number *OrganizationNumber
	if got := number.String(); got != "" {
		t.Errorf("expected nothing written, got %q", got)
	}
}
