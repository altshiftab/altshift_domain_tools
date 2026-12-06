package registration_config

import (
	"context"
	"net/url"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/resolver"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// stubResolver stands in for a resolver, which the config only holds.
type stubResolver struct{}

func (stubResolver) DomainExists(context.Context, string) (bool, error) {
	return false, nil
}

func TestNew(t *testing.T) {
	t.Parallel()

	bootstrapUrl := &url.URL{Scheme: "https", Host: "example.test", Path: "/rdap/dns.json"}
	domainResolver := &stubResolver{}

	testCases := []struct {
		name               string
		options            []Option
		expectBootstrapUrl *url.URL
		expectResolver     resolver.Resolver
		expectFetchCount   int
	}{
		// No options is the ordinary call: the checker fills in IANA's bootstrap and the public
		// resolver itself, so the config leaving them nil is what says "unset".
		{name: "no options leaves everything unset"},
		{
			name:               "a bootstrap url is taken",
			options:            []Option{WithBootstrapUrl(bootstrapUrl)},
			expectBootstrapUrl: bootstrapUrl,
		},
		{
			name:           "a resolver is taken",
			options:        []Option{WithResolver(domainResolver)},
			expectResolver: domainResolver,
		},
		{
			name:             "fetch options are taken",
			options:          []Option{WithFetchOptions(fetch_config.WithMethod("GET"))},
			expectFetchCount: 1,
		},
		{
			// Accumulating rather than replacing: replacing would silently drop what the first call
			// set.
			name: "fetch options accumulate across calls",
			options: []Option{
				WithFetchOptions(fetch_config.WithMethod("GET")),
				WithFetchOptions(fetch_config.WithMethod("POST"), fetch_config.WithMethod("PUT")),
			},
			expectFetchCount: 3,
		},
		// A nil option is skipped rather than panicking, so a caller can pass one conditionally.
		{name: "a nil option is skipped", options: []Option{nil}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			config := New(testCase.options...)
			if config == nil {
				t.Fatalf("%s: expected a config, got nil", testCase.name)
			}

			if config.BootstrapUrl != testCase.expectBootstrapUrl {
				t.Errorf(
					"%s: expected the bootstrap url %v, got %v",
					testCase.name,
					testCase.expectBootstrapUrl,
					config.BootstrapUrl,
				)
			}
			if config.Resolver != testCase.expectResolver {
				t.Errorf("%s: expected the resolver %v, got %v", testCase.name, testCase.expectResolver, config.Resolver)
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
