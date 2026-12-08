package shodan_config

import (
	"net/url"
	"testing"
	"time"

	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

func TestNew(t *testing.T) {
	t.Parallel()

	baseUrl := &url.URL{Scheme: "https", Host: "example.test"}

	testCases := []struct {
		name             string
		options          []Option
		expectBaseUrl    *url.URL
		expectFetchCount int
		// zeroInterval expects the requests unpaced rather than at the default interval.
		zeroInterval bool
	}{
		// No options is the ordinary call: the client fills in its own default base URL, so the
		// config leaving it nil is what says "unset" rather than "the empty URL".
		{name: "no options leaves everything unset"},
		{
			name:          "a base url is taken",
			options:       []Option{WithBaseUrl(baseUrl)},
			expectBaseUrl: baseUrl,
		},
		{
			name:             "fetch options are taken",
			options:          []Option{WithFetchOptions(fetch_config.WithMethod("GET"))},
			expectFetchCount: 1,
		},
		{
			// Accumulating rather than replacing: two calls are how a caller adds to what an
			// earlier one set, and replacing would silently drop it.
			name: "fetch options accumulate across calls",
			options: []Option{
				WithFetchOptions(fetch_config.WithMethod("GET")),
				WithFetchOptions(fetch_config.WithMethod("POST"), fetch_config.WithMethod("PUT")),
			},
			expectFetchCount: 3,
		},
		// A nil option is skipped rather than panicking, so a caller can pass one conditionally.
		{name: "a nil option is skipped", options: []Option{nil}},
		// Zero is a setting rather than "unset": the requests go as they come, which a test of
		// its own stand-in wants.
		{name: "an interval of zero is taken", options: []Option{WithRequestInterval(0)}, zeroInterval: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			config := New(testCase.options...)
			if config == nil {
				t.Fatalf("%s: expected a config, got nil", testCase.name)
			}

			if config.BaseUrl != testCase.expectBaseUrl {
				t.Errorf("%s: expected the base url %v, got %v", testCase.name, testCase.expectBaseUrl, config.BaseUrl)
			}
			expectInterval := DefaultRequestInterval
			if testCase.zeroInterval {
				expectInterval = time.Duration(0)
			}
			if config.RequestInterval != expectInterval {
				t.Errorf("%s: expected the interval %v, got %v", testCase.name, expectInterval, config.RequestInterval)
			}

			if len(config.FetchOptions) != testCase.expectFetchCount {
				t.Errorf(
					"%s: expected %d fetch options, got %d",
					testCase.name,
					testCase.expectFetchCount,
					len(config.FetchOptions),
				)
			}
		})
	}
}
