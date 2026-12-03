package related

import (
	"bytes"
	"encoding/json/v2"
	"log"
	"log/slog"
	"strings"
	"testing"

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
