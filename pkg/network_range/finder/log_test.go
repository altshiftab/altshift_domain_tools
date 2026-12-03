package finder

import (
	"bytes"
	"encoding/json/v2"
	"log"
	"log/slog"
	"net/http"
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
	failing := func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusInternalServerError)
	}

	testCases := []struct {
		name    string
		message string
		strings map[string]string
		texts   []string
		absent  []string
	}{
		{
			name:    "a registry failing is named under network_range, with the error as an object",
			message: "An error occurred when querying a registry.",
			strings: map[string]string{"network_range.source": "ripe"},
			texts:   []string{"error.message"},
			absent:  []string{"registry"},
		},
		{
			name:    "and so is the second",
			message: "An error occurred when querying a registry.",
			strings: map[string]string{"network_range.source": "arin"},
			texts:   []string{"error.message"},
			absent:  []string{"registry"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			buffer := captureLogs(t)

			if _, err := newFinder(t, failing, nil).Find(t.Context(), "example.com"); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			var entry map[string]any
			for line := range bytes.Lines(buffer.Bytes()) {
				var candidate map[string]any
				if err := json.Unmarshal(line, &candidate); err != nil {
					t.Fatalf("a log line is not JSON: %v: %s", err, line)
				}
				if candidate["msg"] != testCase.message {
					continue
				}

				matches := true
				for path, expected := range testCase.strings {
					if value, ok := lookup(candidate, path); !ok || value != expected {
						matches = false
					}
				}
				if matches {
					entry = candidate
					break
				}
			}
			if entry == nil {
				t.Fatalf("no line %q with %v among:\n%s", testCase.message, testCase.strings, buffer)
			}

			for _, path := range testCase.texts {
				if value, ok := lookup(entry, path); !ok {
					t.Errorf("expected %s in the line, got %v", path, entry)
				} else if text, isString := value.(string); !isString || text == "" {
					t.Errorf("expected %s to be a non-empty string, got %#v", path, value)
				}
			}

			for _, name := range testCase.absent {
				if value, ok := entry[name]; ok {
					t.Errorf("expected no %s in the line, got %#v", name, value)
				}
			}
		})
	}
}
