package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/related"
	"github.com/altshiftab/altshift_domain_tools/pkg/related/related_config"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen/internetstiftelsen_config"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// TestSearchesRegistry holds which runs may go ahead: the registry needs no key, so a domain under
// it is searchable without one, and a domain outside it with no key at all is not.
func TestSearchesRegistry(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		domain          string
		whoisXmlKey     string
		hackerTargetKey string
		expect          bool
		expectErr       bool
	}{
		{name: "a .se domain needs no key", domain: "example.se", expect: true},
		{name: "a host under a .nu domain needs none either", domain: "www.example.nu", expect: true},
		{name: "a .se domain with a key asks the registry too", domain: "example.se", whoisXmlKey: "key", expect: true},
		{name: "another domain with no key cannot be searched", domain: "example.com", expectErr: true},
		{name: "another domain with a key is searched without the registry", domain: "example.com", hackerTargetKey: "key"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := searchesRegistry(testCase.domain, testCase.whoisXmlKey, testCase.hackerTargetKey)
			if testCase.expectErr {
				if err == nil {
					t.Errorf("%s: expected an error, got %t", testCase.name, got)
				}

				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			if got != testCase.expect {
				t.Errorf("%s: expected %t, got %t", testCase.name, testCase.expect, got)
			}
		})
	}
}

// registryFinder builds a finder whose registry answers from the handler, with retries off.
func registryFinder(t *testing.T, handler http.HandlerFunc) *related.Finder {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	serverUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("could not parse the server url: %v", err)
	}

	return related.NewFinder(
		related_config.WithInternetstiftelsen(
			internetstiftelsen.NewClient(internetstiftelsen_config.WithBaseUrl(serverUrl)),
		),
		related_config.WithFetchOptions(
			fetch_config.WithHttpClient(server.Client()),
			fetch_config.WithRetryConfig(nil),
		),
	)
}

// answering is a registry holding example.se and example.nu under one number.
func answering(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", internetstiftelsen.ContentType)

	switch request.URL.Path {
	case internetstiftelsen.DomainSearchPath:
		_, _ = io.WriteString(writer, `{"domain":"example.se","ascii":"example.se","holder":`+
			`{"type":"organization","country":"SE","organization":"Example AB","organization_number":"[SE]802405-0190"}}`)
	case internetstiftelsen.ReverseWhoisPath:
		_, _ = io.WriteString(writer, `{"orgno":"[SE]802405-0190","total":2,"truncated":false,"registrars":`+
			`[{"name":"Example Registrar","domains":[{"name":"example.se"},{"name":"example.nu"}]}]}`)
	}
}

// refusing is a registry that has started checking the captcha.
func refusing(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", internetstiftelsen.ContentType)
	writer.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(writer, `{"code":"captcha_failed","message":"Captcha failed"}`)
}

// TestSearchRegistry holds what becomes of the registry failing: the run's error where it is the
// only source, and a logged error beside the paid ones, which are searched all the same.
//
//nolint:paralleltest // Replaces the default logger, which is global.
func TestSearchRegistry(t *testing.T) {
	testCases := []struct {
		name          string
		handler       http.HandlerFunc
		only          bool
		expectDomains []string
		expectErr     error
		expectLogged  bool
	}{
		{name: "an answer is returned", handler: answering, expectDomains: []string{"example.nu"}},
		{name: "an answer is returned when it is the only source", handler: answering, only: true, expectDomains: []string{"example.nu"}},
		{name: "a failure beside the paid sources is logged", handler: refusing, expectLogged: true},
		{
			name:      "a failure as the only source is the run's error",
			handler:   refusing,
			only:      true,
			expectErr: internetstiftelsen.ErrCaptchaRequired,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			previous := slog.Default()
			t.Cleanup(func() { slog.SetDefault(previous) })

			var buffer bytes.Buffer
			slog.SetDefault(newLogger(&buffer))

			domains, err := searchRegistry(t.Context(), registryFinder(t, testCase.handler), "example.se", testCase.only)

			if testCase.expectErr != nil {
				if !errors.Is(err, testCase.expectErr) {
					t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expectErr, err)
				}
			} else if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}

			names := make([]string, 0, len(domains))
			for _, domain := range domains {
				names = append(names, domain.Domain)
			}
			if !slices.Equal(names, testCase.expectDomains) && (len(names) != 0 || len(testCase.expectDomains) != 0) {
				t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expectDomains, names)
			}

			// The line says what failed, so that an answer missing the registry's domains does not
			// pass for a whole one.
			logged := strings.Contains(buffer.String(), "error.message=")
			if logged != testCase.expectLogged {
				t.Errorf("%s: expected an error logged %t, got %q", testCase.name, testCase.expectLogged, buffer.String())
			}
		})
	}
}
