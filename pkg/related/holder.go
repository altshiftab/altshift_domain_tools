package related

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/altshiftab/altshift_domain_tools/pkg/inference"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/internetstiftelsen"
	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
)

// MethodOrganizationNumber is a domain the .se and .nu registry lists under the organisation number
// of the searched domain's holder.
const MethodOrganizationNumber inference.Method = "organization number"

// OrganizationNumberConfidence is what a registry record naming the same party is worth, and this is
// that in the most literal form available here: not an address that matched, nor a name that
// matched as a substring, but the identifier the registry itself holds the party under, read from
// the registry that holds the domain.
//
// It is a method of its own rather than reverse whois by another route, because it is another
// source -- the registry rather than an aggregator of whois records -- so a domain both found is
// two things agreeing, which Combined raises.
const OrganizationNumberConfidence = inference.ConfidenceStrong

// lookUpHolder asks the registry who holds the registration behind the domain, and says which
// registration that is. A domain under any other top-level domain is not asked about, and answers
// with no response and no error; one the registry does not hold is an error wrapping
// internetstiftelsen.ErrNotFound.
//
// The registry is asked about the registration rather than a host under it: www.example.se is held
// by whoever holds example.se. The public-suffix parsing that finds the registration reads only
// lowercase names without the root's dot, where the registry reads any, so the name is brought to
// that form first; otherwise www.Example.SE would be asked about as it stands, and the registry
// holds no such domain.
func (finder *Finder) lookUpHolder(
	ctx context.Context,
	domainName string,
	fetchOptions []fetch_config.Option,
) (string, *internetstiftelsen.DomainResponse, error) {
	registered := registeredDomain(strings.ToLower(strings.TrimSuffix(domainName, ".")))
	if !internetstiftelsen.Covers(registered) {
		return registered, nil, nil
	}

	details, err := finder.internetstiftelsen.QueryDomain(ctx, registered, fetchOptions...)
	if err != nil {
		return registered, nil, altshiftErrors.New(fmt.Errorf("query domain: %w", err), registered)
	}
	if details == nil {
		return registered, nil, altshiftErrors.NewWithTrace(nil_error.New("domain response"), registered)
	}

	return registered, details, nil
}

// registryName is the name the registry gives the domain's holder, for a domain under .se or .nu:
// what the party is registered under, where the domain's own label is only a guess at it. It is
// empty where the registry is not asked, holds no such domain, or names nobody -- a private person,
// whom it publishes without a name.
//
// A failure to ask is logged rather than returned. The name is a better start for the organisation
// search than the guess is, but not a condition of it. A run cancelled meanwhile is not logged as
// such a failure: the registry did not fail, and the caller has the context to tell it by.
func (finder *Finder) registryName(ctx context.Context, domainName string, fetchOptions []fetch_config.Option) string {
	_, details, err := finder.lookUpHolder(ctx, domainName, fetchOptions)
	if err != nil {
		if !errors.Is(err, internetstiftelsen.ErrNotFound) && ctx.Err() == nil {
			slog.WarnContext(
				altshiftContext.WithError(ctx, err),
				"The registry could not be asked for the name of the domain's holder, so the name is guessed from the domain.",
				slog.String("domain", domainName),
			)
		}

		return ""
	}
	if details == nil || details.Holder == nil {
		return ""
	}

	return strings.TrimSpace(details.Holder.Organization)
}

// ReverseOrganizationNumber finds the other domains the registry lists under the same holder as the
// given domain, for a domain under .se or .nu.
//
// Two requests: who holds the domain, and what else that holder's organisation number holds. A
// domain under any other top-level domain asks neither and finds nothing, since the registry holds
// nothing there to ask about; so does a domain the registry does not hold, and one held by a private
// person, whom the registry publishes without a number. Both of the last two are logged rather than
// returned as errors: the domain has no holder to search from, which is an answer.
//
// The registry pages nothing. Where it lists fewer domains than the number holds it says so, and
// what it did list is returned with a warning that it is not all of them.
func (finder *Finder) ReverseOrganizationNumber(
	ctx context.Context,
	domainName string,
	options ...fetch_config.Option,
) ([]*Domain, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if finder == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("finder"))
	}

	if domainName == "" {
		return nil, nil
	}

	fetchOptions := slices.Concat(finder.config.FetchOptions, options)

	registered, details, err := finder.lookUpHolder(ctx, domainName, fetchOptions)
	if err != nil {
		if errors.Is(err, internetstiftelsen.ErrNotFound) {
			slog.InfoContext(
				ctx,
				"The registry holds no such domain, so there is no holder to search by.",
				slog.String("domain", registered),
			)

			return nil, nil
		}

		return nil, fmt.Errorf("look up holder: %w", err)
	}
	if details == nil {
		return nil, nil
	}

	holder := details.Holder

	number, err := holder.Number()
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("holder number: %w", err), registered)
	}
	if number == nil || holder == nil {
		slog.InfoContext(
			ctx,
			"The registry publishes the domain's holder without an organisation number, so no search by it was made.",
			slog.String("domain", registered),
		)

		return nil, nil
	}

	held, err := finder.internetstiftelsen.QueryOrganizationNumber(ctx, number, fetchOptions...)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("query organization number: %w", err), number.String())
	}
	if held == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("organization number response"), number.String())
	}

	organizationName := strings.TrimSpace(holder.Organization)
	names := held.Names()

	if held.Truncated {
		slog.WarnContext(
			ctx,
			"The registry listed only some of the domains the holder's organisation number holds.",
			slog.String("domain", registered),
			slog.Group(
				"organization",
				slog.String("id", number.String()),
				slog.String("name", organizationName),
			),
			slog.Int("domains_count", held.Total),
			slog.Int("domains_listed", len(names)),
		)
	}

	// The searched domain is among what its holder holds, and is told apart by the form the registry
	// lists names in: lowercase, and ASCII where the name was given in Unicode -- exämple.se is
	// listed as xn--exmple-cua.se, which no comparison with what the caller typed would match.
	searched := map[string]struct{}{registered: {}}
	if ascii := strings.ToLower(strings.TrimSpace(details.Ascii)); ascii != "" {
		searched[ascii] = struct{}{}
	}

	// The number, and the name the registry gives the party, which is what an operator checking the
	// attribution would want to read beside it.
	via := []string{number.String()}
	if organizationName != "" {
		via = append(via, organizationName)
	}

	found := make([]*Domain, 0, len(names))
	for _, name := range names {
		if _, isSearched := searched[name]; isSearched {
			continue
		}

		found = append(found, &Domain{
			Domain:           name,
			RegisteredDomain: registeredDomain(name),
			Inferences: []*inference.Inference{
				// A copy each, so that no domain's inference shares its steps with another's.
				inference.New(MethodOrganizationNumber, OrganizationNumberConfidence, slices.Clone(via)...),
			},
		})
	}

	return Merge(found...), nil
}
