// Package related_config holds the settings of a related-domain finder.
package related_config

import (
	"github.com/altshiftab/altshift_domain_tools/pkg/resolver"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/hackertarget"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/rdap"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/whoisxml"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

type Config struct {
	// The source clients. A nil one is built with its own defaults.
	WhoisXml           *whoisxml.Client
	HackerTarget       *hackertarget.Client
	Internetstiftelsen *internetstiftelsen.Client
	// Rdap is what a network's registry record is read with. Nil is a client that finds the registry
	// from the bootstrap lists, which is every registry rather than one.
	Rdap *rdap.Client
	// Shodan is what a network's services are read from: the names its addresses are known by and
	// the certificates they present.
	Shodan *shodan.Client

	// The keys the paid sources need. None is anonymous; the registry's own search is.
	WhoisXmlApiKey     string
	HackerTargetApiKey string
	// ShodanApiKey is what a network search reads Shodan with. Without one, Shodan is not asked:
	// it adds to what the network search finds rather than being the whole of it.
	ShodanApiKey string

	// SharedHostingDomainLimit overrides how many domains one address may serve before co-location
	// is taken to say nothing about ownership. Zero is the default.
	SharedHostingDomainLimit int

	// ReverseWhoisMatchLimit overrides how many domains a reverse-whois term may match before its
	// results are left unbought. Zero is the default. Raising it past what one response holds is
	// what has a search read more than one page, and pages bill one credit each.
	ReverseWhoisMatchLimit int

	// ReverseWhoisOrganizationMatchLimit overrides the same bound for the organisation pivot, which
	// has its own because a name matches far more loosely than an address does. Zero is the default.
	ReverseWhoisOrganizationMatchLimit int

	// SearchTypes is which registration records a reverse-whois search reads -- the current ones,
	// the historic ones, or both. Empty is the default, which is the current ones alone: the
	// historic sweep is worth making once per domain, and a monitor that repeats should not buy the
	// past again on every run. Each type is a search of its own and bills as one.
	SearchTypes []string

	// AddressResolver reads the addresses the reverse-IP search starts from. A nil one is the
	// standard library's resolver.
	AddressResolver resolver.AddressResolver

	// NameServerResolver reads the nameservers the corroboration check compares. A nil one is the
	// standard library's resolver.
	NameServerResolver resolver.NameServerResolver

	// NameServerClusterSize overrides how many domains must share a set of nameservers before the
	// sharing is taken to mean anything. Zero is the default.
	NameServerClusterSize int

	// PointerResolver reads the names a network's addresses are given in reverse DNS. Nil is the
	// standard library's resolver.
	PointerResolver resolver.PointerResolver

	// MaxNetworkAddresses bounds how many of a network's addresses one search asks the reverse-IP
	// lookup about. Zero is the default.
	//
	// It is a budget rather than a sanity bound. Each address is a call against a daily quota the
	// nightly runs also draw on, so a network is never worth more of it than this.
	MaxNetworkAddresses int
	// MaxSweepAddresses bounds how large a network has its reverse DNS read address by address.
	// Zero is the default.
	MaxSweepAddresses int
	// MaxShodanPages bounds how many pages of Shodan's answer one network search reads, across all
	// its pieces. Each page is a hundred services and a query credit. Zero is the default.
	MaxShodanPages int

	// FetchOptions are passed to every source call, on top of whatever the clients were built with.
	FetchOptions []fetch_config.Option
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{}
	for _, option := range options {
		if option != nil {
			option(config)
		}
	}

	return config
}

func WithWhoisXml(client *whoisxml.Client) Option {
	return func(config *Config) {
		config.WhoisXml = client
	}
}

func WithHackerTarget(client *hackertarget.Client) Option {
	return func(config *Config) {
		config.HackerTarget = client
	}
}

func WithInternetstiftelsen(client *internetstiftelsen.Client) Option {
	return func(config *Config) {
		config.Internetstiftelsen = client
	}
}

func WithRdap(client *rdap.Client) Option {
	return func(config *Config) {
		config.Rdap = client
	}
}

func WithShodan(client *shodan.Client) Option {
	return func(config *Config) {
		config.Shodan = client
	}
}

func WithShodanApiKey(apiKey string) Option {
	return func(config *Config) {
		config.ShodanApiKey = apiKey
	}
}

func WithMaxShodanPages(limit int) Option {
	return func(config *Config) {
		config.MaxShodanPages = limit
	}
}

func WithPointerResolver(pointerResolver resolver.PointerResolver) Option {
	return func(config *Config) {
		config.PointerResolver = pointerResolver
	}
}

func WithMaxNetworkAddresses(limit int) Option {
	return func(config *Config) {
		config.MaxNetworkAddresses = limit
	}
}

func WithMaxSweepAddresses(limit int) Option {
	return func(config *Config) {
		config.MaxSweepAddresses = limit
	}
}

func WithWhoisXmlApiKey(apiKey string) Option {
	return func(config *Config) {
		config.WhoisXmlApiKey = apiKey
	}
}

func WithHackerTargetApiKey(apiKey string) Option {
	return func(config *Config) {
		config.HackerTargetApiKey = apiKey
	}
}

func WithSharedHostingDomainLimit(limit int) Option {
	return func(config *Config) {
		config.SharedHostingDomainLimit = limit
	}
}

func WithReverseWhoisMatchLimit(limit int) Option {
	return func(config *Config) {
		config.ReverseWhoisMatchLimit = limit
	}
}

func WithReverseWhoisOrganizationMatchLimit(limit int) Option {
	return func(config *Config) {
		config.ReverseWhoisOrganizationMatchLimit = limit
	}
}

func WithSearchTypes(searchTypes ...string) Option {
	return func(config *Config) {
		config.SearchTypes = searchTypes
	}
}

func WithAddressResolver(addressResolver resolver.AddressResolver) Option {
	return func(config *Config) {
		config.AddressResolver = addressResolver
	}
}

func WithNameServerResolver(nameServerResolver resolver.NameServerResolver) Option {
	return func(config *Config) {
		config.NameServerResolver = nameServerResolver
	}
}

func WithNameServerClusterSize(size int) Option {
	return func(config *Config) {
		config.NameServerClusterSize = size
	}
}

func WithFetchOptions(fetchOptions ...fetch_config.Option) Option {
	return func(config *Config) {
		config.FetchOptions = append(config.FetchOptions, fetchOptions...)
	}
}
