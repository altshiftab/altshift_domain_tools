package related

import (
	"bytes"
	"encoding/json/v2"
	"log"
	"log/slog"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/related/related_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen"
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
