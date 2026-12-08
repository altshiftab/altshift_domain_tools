// Package shodan_config holds the settings of a Shodan client.
package shodan_config

import (
	"net/url"
	"time"

	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// DefaultRequestInterval is the least time between two requests of a client: the API takes one a
// second from a key, and answers a faster one with a 429.
const DefaultRequestInterval = time.Second

type Config struct {
	BaseUrl      *url.URL
	FetchOptions []fetch_config.Option
	// RequestInterval is the least time between two requests of the client. Zero or less sends them
	// as they come.
	RequestInterval time.Duration
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{RequestInterval: DefaultRequestInterval}
	for _, option := range options {
		if option != nil {
			option(config)
		}
	}

	return config
}

func WithBaseUrl(baseUrl *url.URL) Option {
	return func(config *Config) {
		config.BaseUrl = baseUrl
	}
}

func WithFetchOptions(fetchOptions ...fetch_config.Option) Option {
	return func(config *Config) {
		config.FetchOptions = append(config.FetchOptions, fetchOptions...)
	}
}

func WithRequestInterval(requestInterval time.Duration) Option {
	return func(config *Config) {
		config.RequestInterval = requestInterval
	}
}
