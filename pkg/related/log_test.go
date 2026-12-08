package related

import (
	"bytes"
	"encoding/json/v2"
	"log"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/related/related_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan"
	"github.com/altshiftab/utils_go/pkg/log/error_logger"
)

// captureLogs points the default logger at a buffer, through the context logger the services
// importing this package log with, so a test reads the JSON they would ship.
//
// It swaps process-wide state, so a test calling it cannot be parallel.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	var buffer bytes.Buffer
	slog.SetDefault(error_logger.New(slog.NewJSONHandler(&buffer, nil)).Logger)

	return &buffer
}

// lookup follows a dotted path through the objects of a decoded log line.
func lookup(entry map[string]any, path string) (any, bool) {
	var value any = entry
	for key := range strings.SplitSeq(path, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		if value, ok = object[key]; !ok {
			return nil, false
		}
	}

	return value, true
}

// TestLogLineShapes holds the lines to the shapes Elasticsearch maps their names as. A name ECS
// keeps for an object, logged as a plain value, gets the whole line refused.
//
//nolint:paralleltest // Replaces the default logger, which is global.
func TestLogLineShapes(t *testing.T) {
	testCases := []struct {
		name    string
		run     func(t *testing.T)
		message string
		strings map[string]string
		numbers map[string]float64
		lists   map[string][]string
		texts   []string
	}{
		{
			name: "a guessed name dropped is logged as the organization's name",
			run: func(t *testing.T) {
				finder := whoisXmlFinder(t, reverseWhoisHandler(t, map[string]int{}, nil))
				if _, err := finder.ReverseWhoisOrganization(t.Context(), "ab.se", "", nil); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The name guessed from the domain is not worth searching on, so no organisation search was made.",
			strings: map[string]string{"organization.name": "ab", "domain": "ab.se"},
			texts:   []string{"reason"},
		},
		{
			name: "a failed search is logged with the error as an object",
			run: func(t *testing.T) {
				var gathered results
				gathered.collect([]*Domain{{Domain: "example.net"}})
				gathered.record(errFirstSearch)

				if _, err := gathered.finish(t.Context(), 2, "searching"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "searching",
			texts:   []string{"error.message"},
		},
		{
			name: "a registry that cannot be asked for a name is logged with the error as an object",
			run: func(t *testing.T) {
				standIn := newRegistryStandIn()
				standIn.refusals = map[string]string{internetstiftelsen.DomainSearchPath: internetstiftelsen.CodeCaptchaFailed}

				finder := whoisXmlFinder(
					t,
					reverseWhoisHandler(t, map[string]int{"example": 0}, nil),
					related_config.WithInternetstiftelsen(registryClient(t, standIn)),
				)
				if _, err := finder.ReverseWhoisOrganization(t.Context(), "example.se", "", nil); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The registry could not be asked for the name of the domain's holder, so the name is guessed from the domain.",
			strings: map[string]string{"domain": "example.se"},
			texts:   []string{"error.message"},
		},
		{
			name: "a registered name dropped is logged as the organization's name",
			run: func(t *testing.T) {
				standIn := newRegistryStandIn()
				standIn.organization = "Data Group AB"

				finder := whoisXmlFinder(
					t,
					reverseWhoisHandler(t, map[string]int{"example": 0}, nil),
					related_config.WithInternetstiftelsen(registryClient(t, standIn)),
				)
				if _, err := finder.ReverseWhoisOrganization(t.Context(), "example.se", "", nil); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The name the registry gives the domain's holder is not worth searching on, so the name guessed from the domain is tried instead.",
			strings: map[string]string{"domain": "example.se", "organization.name": "Data Group AB"},
			texts:   []string{"reason"},
		},
		{
			name: "a registered name matching nothing is logged as the organization's name",
			run: func(t *testing.T) {
				standIn := newRegistryStandIn()
				standIn.organization = "Example Holding AB"

				finder := whoisXmlFinder(
					t,
					reverseWhoisHandler(t, map[string]int{"Example Holding": 0, "example": 0}, nil),
					related_config.WithInternetstiftelsen(registryClient(t, standIn)),
				)
				if _, err := finder.ReverseWhoisOrganization(t.Context(), "example.se", "", nil); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The name the registry gives the domain's holder matched no registration, so the name guessed from the domain is tried instead.",
			strings: map[string]string{"domain": "example.se", "organization.name": "Example Holding AB"},
		},
		{
			name: "a truncated holder search names the organisation as an object",
			run: func(t *testing.T) {
				standIn := newRegistryStandIn()
				standIn.listed = 1

				if _, err := registryFinder(t, standIn).ReverseOrganizationNumber(t.Context(), "example.se"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The registry listed only some of the domains the holder's organisation number holds.",
			strings: map[string]string{
				"domain":            "example.se",
				"organization.id":   exampleOrganizationNumber,
				"organization.name": exampleOrganizationName,
			},
			numbers: map[string]float64{"domains_count": 4, "domains_listed": 1},
		},
		{
			name: "a holder without a number is logged with the domain",
			run: func(t *testing.T) {
				if _, err := registryFinder(t, newRegistryStandIn()).ReverseOrganizationNumber(t.Context(), "private.se"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The registry publishes the domain's holder without an organisation number, so no search by it was made.",
			strings: map[string]string{"domain": "private.se"},
		},
		{
			name: "a network too large to walk is logged as an object",
			run: func(t *testing.T) {
				data := &reverseIpServer{}
				finder := data.finder(t, stubPointerResolver{}, related_config.WithMaxSweepAddresses(4))
				if _, err := finder.ReverseNetwork(t.Context(), "192.0.2.0/29"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "A network is too large to walk address by address, so its reverse DNS and reverse IP were not read.",
			lists:   map[string][]string{"network_range.networks": {"192.0.2.0/29"}},
			numbers: map[string]float64{"network_range.addresses": 8, "network_range.limit": 4},
		},
		{
			name: "a network with more named addresses than the budget is logged as an object",
			run: func(t *testing.T) {
				data := &reverseIpServer{hosts: map[string][]string{"192.0.2.1": {}, "192.0.2.2": {}}}
				finder := data.finder(
					t,
					stubPointerResolver{"192.0.2.1": {"a.example.com"}, "192.0.2.2": {"b.example.com"}, "192.0.2.3": {"c.example.com"}},
					related_config.WithMaxNetworkAddresses(2),
				)
				if _, err := finder.ReverseNetwork(t.Context(), "192.0.2.0/29"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "A network has more named addresses than the reverse-IP lookup may be asked about, so only the first of them were.",
			lists:   map[string][]string{"network_range.networks": {"192.0.2.0/29"}},
			numbers: map[string]float64{"network_range.named_addresses": 3, "network_range.limit": 2},
		},
		{
			name: "a network search out of Shodan pages is logged as an object",
			run: func(t *testing.T) {
				stand := &shodanServer{}
				data := &reverseIpServer{hosts: answered(t, "192.0.2.0/30", "192.0.2.8/30")}
				finder := data.finder(t, stubPointerResolver{}, append(stand.options(t), related_config.WithMaxShodanPages(1))...)
				if _, err := finder.ReverseNetworks(t.Context(), []string{"192.0.2.0/30", "192.0.2.8/30"}); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "A network search spent its Shodan pages before reaching all of the network's pieces.",
			lists:   map[string][]string{"network_range.networks": {"192.0.2.0/30", "192.0.2.8/30"}},
			numbers: map[string]float64{"network_range.shodan_page_limit": 1},
		},
		{
			name: "a network with more services than a search reads is logged as an object",
			run: func(t *testing.T) {
				stand := &shodanServer{answers: map[string]*shodanAnswer{
					"net:192.0.2.0/30": {banners: []*shodan.Banner{{IpString: "192.0.2.1", Port: 80}}, total: 300},
				}}
				data := &reverseIpServer{hosts: answered(t, "192.0.2.0/30")}
				if _, err := data.finder(t, stubPointerResolver{}, stand.options(t)...).ReverseNetwork(t.Context(), "192.0.2.0/30"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "A network has more services in Shodan than a search reads, so only the first of them were.",
			strings: map[string]string{"network_range.network": "192.0.2.0/30"},
			numbers: map[string]float64{"network_range.shodan_services_read": 1, "network_range.shodan_services": 300},
		},
		{
			name: "a failed Shodan search is logged with the error as an object",
			run: func(t *testing.T) {
				stand := &shodanServer{answers: map[string]*shodanAnswer{
					"net:192.0.2.0/30": {status: http.StatusInternalServerError, body: `{"error": "busy"}`},
				}}
				data := &reverseIpServer{hosts: answered(t, "192.0.2.0/30", "192.0.2.8/30")}
				finder := data.finder(t, stubPointerResolver{}, stand.options(t)...)
				if _, err := finder.ReverseNetworks(t.Context(), []string{"192.0.2.0/30", "192.0.2.8/30"}); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "An error occurred when searching Shodan for a network.",
			texts:   []string{"error.message"},
		},
		{
			// A resolver failing is not an address without a name, and is counted apart from one.
			name: "reverse DNS lookups that failed are counted as an object",
			run: func(t *testing.T) {
				data := &reverseIpServer{hosts: map[string][]string{"192.0.2.0": {}, "192.0.2.1": {}}}
				finder := data.finder(t, failingPointerResolver{})
				if _, err := finder.ReverseNetwork(t.Context(), "192.0.2.0/31"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "Some of a network's addresses could not have their reverse DNS read, and were taken to have no name.",
			numbers: map[string]float64{"network_range.addresses": 2, "network_range.failed_lookups": 2},
		},
		{
			name: "an unregistered domain is logged with the domain",
			run: func(t *testing.T) {
				if _, err := registryFinder(t, newRegistryStandIn()).ReverseOrganizationNumber(t.Context(), "unregistered.se"); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			},
			message: "The registry holds no such domain, so there is no holder to search by.",
			strings: map[string]string{"domain": "unregistered.se"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			buffer := captureLogs(t)

			testCase.run(t)

			var entry map[string]any
			for line := range bytes.Lines(buffer.Bytes()) {
				var candidate map[string]any
				if err := json.Unmarshal(line, &candidate); err != nil {
					t.Fatalf("a log line is not JSON: %v: %s", err, line)
				}
				if candidate["msg"] == testCase.message {
					entry = candidate
					break
				}
			}
			if entry == nil {
				t.Fatalf("no line %q among:\n%s", testCase.message, buffer)
			}

			for path, expected := range testCase.strings {
				if value, ok := lookup(entry, path); !ok || value != expected {
					t.Errorf("expected %s to be %q, got %#v in %v", path, expected, value, entry)
				}
			}

			for path, expected := range testCase.numbers {
				if value, ok := lookup(entry, path); !ok || value != expected {
					t.Errorf("expected %s to be %v, got %#v in %v", path, expected, value, entry)
				}
			}

			// A list of strings in every line, however many it holds, so that the name keeps one type.
			for path, expected := range testCase.lists {
				value, ok := lookup(entry, path)
				items, isList := value.([]any)
				if !ok || !isList {
					t.Errorf("expected %s to be a list, got %#v in %v", path, value, entry)

					continue
				}

				got := make([]string, 0, len(items))
				for _, item := range items {
					text, isString := item.(string)
					if !isString {
						t.Errorf("expected %s to hold strings, got %#v", path, item)
					}
					got = append(got, text)
				}

				if !slices.Equal(got, expected) {
					t.Errorf("expected %s to be %q, got %q", path, expected, got)
				}
			}

			for _, path := range testCase.texts {
				if value, ok := lookup(entry, path); !ok {
					t.Errorf("expected %s in the line, got %v", path, entry)
				} else if text, isString := value.(string); !isString || text == "" {
					t.Errorf("expected %s to be a non-empty string, got %#v", path, value)
				}
			}
		})
	}
}
