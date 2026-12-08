package related

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/altshiftab/altshift_domain_tools/pkg/cidr"
	"github.com/altshiftab/altshift_domain_tools/pkg/email"
	"github.com/altshiftab/altshift_domain_tools/pkg/inference"
	"github.com/altshiftab/altshift_domain_tools/pkg/resolver"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/hackertarget"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/rdap"
	"github.com/altshiftab/altshift_domain_tools/pkg/sources/shodan"
	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
	"github.com/altshiftab/utils_go/pkg/net/types/domain_parts"
	altshiftErrgroup "github.com/altshiftab/utils_go/pkg/sync/errgroup"
)

// The methods that attribute a domain from a network rather than from another domain, and what each
// is worth.
//
// All of them are weak, and for the same reason: a network is somebody's, but the names around it
// are not necessarily that somebody's. A registry record carries the addresses of whoever filled it
// in -- the holder, its provider, the provider's abuse desk -- and does not say which is which. An
// address in a hosting provider's range serves the provider's customers, and presents whichever
// certificate the provider made its default. Each is a lead for a person to judge, which is all a
// proposal is.
const (
	// MethodNetworkContact is an address on the network's registry record: on a contact's card, or
	// written into the network's description or a contact's remarks.
	MethodNetworkContact     inference.Method = "network contact"
	NetworkContactConfidence                  = inference.ConfidenceWeak

	// MethodReverseDns is the name an address of the network is given in reverse DNS, which is
	// whatever its holder -- or the holder's provider -- chose to call it.
	MethodReverseDns     inference.Method = "reverse dns"
	ReverseDnsConfidence                  = inference.ConfidenceWeak

	// MethodCertificate is a name on the certificate a service of the network presented, as Shodan's
	// crawlers found it: a domain whoever runs the service holds a certificate for. It is a method of
	// its own rather than a kind of reverse IP, because it is not one: a name resolving to an address
	// is the name's holder pointing at it, and a certificate is the address's operator claiming the
	// name. Where it agrees with another method -- the address's reverse DNS, or the reverse-IP
	// lookup -- Combined raises the domain, which is the case worth raising. The names Shodan copies
	// from a certificate into the names it knows the address by are the certificate's, not a second
	// method agreeing with it.
	MethodCertificate     inference.Method = "certificate"
	CertificateConfidence                  = inference.ConfidenceWeak
)

// DefaultMaxNetworkAddresses bounds how many of a network's addresses one search asks the reverse-IP
// lookup about.
//
// Sixty-four, because each is a call against a daily allowance of five hundred on the smallest plan,
// which the nightly lookups from domains also draw on. A /26 is asked about whole; anything larger
// has its addresses chosen by reverse DNS, and the first this many of those are asked about.
const DefaultMaxNetworkAddresses = 64

// DefaultMaxShodanPages bounds how many pages of Shodan's answer one network search reads, across all
// the network's pieces.
//
// A page is a hundred services and a query credit, against a monthly allowance of ten thousand on
// the smallest plan. A /24 is rarely more than one page; ten is a network a thousand services large,
// past which it is a provider's rather than a party's.
const DefaultMaxShodanPages = 10

// DefaultMaxSweepAddresses bounds how large a network has its reverse DNS read address by address.
//
// A /16 is sixty-five thousand questions to a resolver, which is a minute's work. Anything larger is
// a provider's allocation rather than a party's network, and is not walked at all.
const DefaultMaxSweepAddresses = 1 << 16

// How many questions are in flight at once. The reverse-IP lookup is a metered API that asks to be
// called gently. Reverse DNS goes to whatever resolver the caller has, which on a cloud host is a
// shared one with a rate limit of its own, and a /16 is sixty-five thousand questions to it.
const (
	reverseIpConcurrency  = 2
	reverseDnsConcurrency = 16
)

// mailboxDomains are the domains a mailbox is had at by anybody: the free-mail providers, and the
// registries, whose own addresses turn up on their records.
//
// An address at one says who wrote the record, not whose the network is, and proposing gmail.com as
// a customer's domain because a contact used it would be noise by construction. The carriers and
// hosts are left out separately, by providersOwn: an abuse desk at a carrier is the same noise.
var mailboxDomains = []string{
	"126.com",
	"163.com",
	"aol.com",
	"fastmail.com",
	"gmail.com",
	"gmx.com",
	"gmx.de",
	"gmx.net",
	"googlemail.com",
	"hotmail.com",
	"hotmail.se",
	"icloud.com",
	"live.com",
	"live.se",
	"mac.com",
	"mail.com",
	"mail.ru",
	"me.com",
	"msn.com",
	"outlook.com",
	"pm.me",
	"proton.me",
	"protonmail.com",
	"qq.com",
	"web.de",
	"yahoo.com",
	"yahoo.se",
	"yandex.com",
	"yandex.ru",
	"zoho.com",

	"afrinic.net",
	"apnic.net",
	"arin.net",
	"iana.org",
	"lacnic.net",
	"nro.net",
	"ripe.net",
}

// mailboxProvider reports whether a registration is one of mailboxDomains.
func mailboxProvider(registered string) bool {
	return slices.Contains(mailboxDomains, strings.ToLower(registered))
}

// maxNetworkAddresses is the configured limit, or the default where none was set.
func (finder *Finder) maxNetworkAddresses() int {
	if limit := finder.config.MaxNetworkAddresses; limit > 0 {
		return limit
	}

	return DefaultMaxNetworkAddresses
}

// maxShodanPages is the configured limit, or the default where none was set.
func (finder *Finder) maxShodanPages() int {
	if limit := finder.config.MaxShodanPages; limit > 0 {
		return limit
	}

	return DefaultMaxShodanPages
}

// maxSweepAddresses is the configured limit, or the default where none was set.
func (finder *Finder) maxSweepAddresses() int {
	if limit := finder.config.MaxSweepAddresses; limit > 0 {
		return limit
	}

	return DefaultMaxSweepAddresses
}

// pointerResolver is the configured resolver, or the standard library's where none was set.
func (finder *Finder) pointerResolver() resolver.PointerResolver {
	if configured := finder.config.PointerResolver; configured != nil {
		return configured
	}

	return net.DefaultResolver
}

// contactSource says where on the record an address was written, for an operator to find it again.
func contactSource(address *rdap.Address) string {
	if address == nil {
		return ""
	}

	if address.Contact == nil {
		return "network remarks"
	}

	// A contact is named by its handle, which is what the registry finds it by, or by its name where
	// the registry gave it no handle.
	named := cmp.Or(address.Contact.Handle, address.Contact.Name)

	if address.Field == rdap.FieldRemarks {
		if named == "" {
			return "remarks on a contact"
		}

		return "remarks on " + named
	}

	contact := "contact"
	if named != "" {
		contact += " " + named
	}

	if len(address.Contact.Roles) == 0 {
		return contact
	}

	return strings.Join(address.Contact.Roles, " and ") + " " + contact
}

// NetworkContacts finds the domains of the addresses on a network's registry record.
//
// Every address the record carries counts, wherever it was written: a contact card's, and one in the
// free text of the network or of a contact. The free text is not a nicety. A provider's assignment to
// a customer carries the provider's abuse desk as its abuse contact, inherited from the allocation,
// and names the customer's own abuse address in its description -- so the field alone would find
// the provider and never the customer.
//
// The domains come back as they were written, and include the provider's as readily as the holder's:
// the record does not say which party an address belongs to, and neither can this. The free-mail
// providers, the registries and the providers in providerDomains are left out, being nobody's
// domain in particular.
func (finder *Finder) NetworkContacts(
	ctx context.Context,
	network string,
	options ...fetch_config.Option,
) ([]*Domain, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if finder == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("finder"))
	}

	if strings.TrimSpace(network) == "" {
		return nil, nil
	}

	record, err := finder.rdap.Network(ctx, network, slices.Concat(finder.config.FetchOptions, options)...)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("rdap network: %w", err), network)
	}

	// No registry holds the network, as for private space, or the one that should has no record.
	if record == nil {
		return []*Domain{}, nil
	}

	found := make([]*Domain, 0)

	for _, written := range record.Addresses() {
		if written == nil {
			continue
		}

		parts := domain_parts.New(email.Domain(written.Address))
		if parts == nil || parts.RegisteredDomain == "" || parts.TopLevelDomain == "" {
			continue
		}

		registered := parts.RegisteredDomain
		if mailboxProvider(registered) || providersOwn(registered) {
			continue
		}

		found = append(found, &Domain{
			Domain:           registered,
			RegisteredDomain: registered,
			Inferences: []*inference.Inference{
				inference.New(
					MethodNetworkContact,
					NetworkContactConfidence,
					network,
					contactSource(written),
					written.Address,
				),
			},
		})
	}

	return Merge(found...), nil
}

// pointers reads the reverse DNS of every address, and returns the names of the ones that have any.
//
// Most addresses have none, and an address whose lookup failed is treated as one of those: a name
// that could not be read leads nowhere either way. Failures other than the name not existing are
// counted and reported, though, because a resolver that has started refusing answers looks exactly
// like a network nobody named, and the walk would choose what to spend the reverse-IP allowance on
// from that.
func (finder *Finder) pointers(ctx context.Context, addresses []netip.Addr) map[netip.Addr][]string {
	var (
		found  = make(map[netip.Addr][]string)
		failed atomic.Int64
		lock   sync.Mutex
		group  altshiftErrgroup.Group
	)

	group.SetLimit(reverseDnsConcurrency)

	pointerResolver := finder.pointerResolver()

	for _, address := range addresses {
		if ctx.Err() != nil {
			break
		}

		group.Go(func() error {
			names, err := pointerResolver.LookupAddr(ctx, address.String())
			if err != nil {
				if dnsError, ok := errors.AsType[*net.DNSError](err); !ok || !dnsError.IsNotFound {
					failed.Add(1)
				}

				return nil
			}
			cleaned := make([]string, 0, len(names))
			for _, name := range names {
				if name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")); name != "" {
					cleaned = append(cleaned, name)
				}
			}

			// An answer of nothing but blanks names the address no more than no answer does, and
			// must not spend the reverse-IP allowance as a named address would.
			if len(cleaned) == 0 {
				return nil
			}

			lock.Lock()
			defer lock.Unlock()
			found[address] = cleaned

			return nil
		})
	}

	// Every function returns nil; the wait is for them to finish.
	_ = group.Wait()

	if count := failed.Load(); count > 0 && ctx.Err() == nil {
		slog.WarnContext(
			ctx,
			"Some of a network's addresses could not have their reverse DNS read, and were taken to have no name.",
			slog.Group(
				"network_range",
				slog.Int("addresses", len(addresses)),
				slog.Int64("failed_lookups", count),
			),
		)
	}

	return found
}

// networkWalk is the IPv4 networks one search reads address by address, none of them inside
// another, so that no address is read twice.
type networkWalk struct {
	prefixes []netip.Prefix
	labels   []string
	size     int
}

// newWalk reads the networks to walk. An empty one is passed over, and so is an IPv6 one: the
// reverse-IP lookup takes nothing else, and an IPv6 network is too large to read the reverse DNS of
// address by address.
func newWalk(networks []string) (*networkWalk, error) {
	prefixes := make([]netip.Prefix, 0, len(networks))

	for _, network := range networks {
		if strings.TrimSpace(network) == "" {
			continue
		}

		prefix, err := cidr.Parse(network)
		if err != nil {
			return nil, fmt.Errorf("cidr parse: %w", err)
		}

		if prefix.Addr().Is4() {
			prefixes = append(prefixes, prefix)
		}
	}

	// The widest first, so that a network inside one already kept is found to be.
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(a.Bits(), b.Bits()), a.Addr().Compare(b.Addr()))
	})

	kept := make([]netip.Prefix, 0, len(prefixes))
	size := 0

	for _, prefix := range prefixes {
		if slices.ContainsFunc(kept, prefix.Overlaps) {
			continue
		}

		kept = append(kept, prefix)
		size += 1 << (32 - prefix.Bits())
	}

	slices.SortFunc(kept, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })

	return &networkWalk{prefixes: kept, labels: cidr.Strings(kept), size: size}, nil
}

// addresses lists every address of the walk, in order.
func (walk *networkWalk) addresses() []netip.Addr {
	addresses := make([]netip.Addr, 0, walk.size)

	for _, prefix := range walk.prefixes {
		for address := prefix.Addr(); prefix.Contains(address); address = address.Next() {
			addresses = append(addresses, address)
		}
	}

	return addresses
}

// networkOf names the network of the walk an address is in, which is what a reason gives as the
// first step to it.
func (walk *networkWalk) networkOf(address netip.Addr) string {
	for index, prefix := range walk.prefixes {
		if prefix.Contains(address) {
			return walk.labels[index]
		}
	}

	return ""
}

// reverseDnsDomains turns the names the addresses are given into the registrations behind them.
//
// One reason per domain, at the first address that names it. A provider names every address of a
// customer's range under its own domain, and two hundred reasons saying the same thing are one.
func reverseDnsDomains(walk *networkWalk, addresses []netip.Addr, names map[netip.Addr][]string) []*Domain {
	seen := make(map[string]struct{})
	found := make([]*Domain, 0)

	for _, address := range addresses {
		registered := registeredDomainNames(names[address])
		slices.Sort(registered)

		for _, name := range registered {
			if _, ok := seen[name]; ok || name == "" || providersOwn(name) {
				continue
			}
			seen[name] = struct{}{}

			found = append(found, &Domain{
				Domain:           name,
				RegisteredDomain: name,
				Inferences: []*inference.Inference{
					inference.New(MethodReverseDns, ReverseDnsConfidence, walk.networkOf(address), address.String()),
				},
			})
		}
	}

	return found
}

// shodanSighting is what Shodan's crawlers saw at one address: the names it is known by, the names
// on the certificates its services presented, and the registrations those name, each at the lowest
// port presenting it.
type shodanSighting struct {
	network          string
	hostnames        []string
	certificateNames map[string]struct{}
	certificates     map[string]int
}

// shodanDomains reads what Shodan's crawlers saw in the walk's networks: the names each address is
// known by, which is what the reverse-IP lookup answers for one address, and the names on the
// certificate each service presented.
//
// One search per network rather than one question per address, which is what makes it worth asking:
// a /24 is one query credit, where the reverse-IP lookup takes a call for each address. It sees only
// the addresses Shodan found a service on.
//
// An address is judged as the reverse-IP lookup judges one: past the shared-hosting limit, counting
// its names and its certificates' together, it says nothing about who owns what. Of the names it is
// known by, the ones its own reverse DNS gives are left to that, and the ones on a certificate it
// presented to the certificate: Shodan's list holds both, and one record read twice is not two
// methods agreeing.
//
// The pages are one budget across the networks, each search charged the pages it asked for, a
// failed one's among them; what a failed search read before it failed is kept. The key being refused
// stops the searching, every further search being refused the same way. Any other failure is one
// network's, and is logged; every search failing is an error.
func (finder *Finder) shodanDomains(
	ctx context.Context,
	walk *networkWalk,
	pointers map[netip.Addr][]string,
	fetchOptions []fetch_config.Option,
) ([]*Domain, error) {
	apiKey := finder.config.ShodanApiKey
	budget := finder.maxShodanPages()

	var (
		banners  []*shodan.Banner
		failures []error
		searched int
		stopErr  error
	)

	for _, network := range walk.labels {
		if budget <= 0 {
			slog.WarnContext(
				ctx,
				"A network search spent its Shodan pages before reaching all of the network's pieces.",
				slog.Group(
					"network_range",
					slog.Any("networks", walk.labels),
					slog.Int("shodan_page_limit", finder.maxShodanPages()),
				),
			)

			break
		}

		searched++

		result, err := finder.shodan.Search(ctx, shodan.NetworkQuery(network), apiKey, budget, fetchOptions...)
		if result != nil {
			banners = append(banners, result.Banners...)
			// A search asks for at least one page, matches or not.
			budget -= max(result.Pages, 1)
		}

		if err != nil {
			err = altshiftErrors.New(fmt.Errorf("shodan search: %w", err), network)
			if errors.Is(err, shodan.ErrRefused) || ctx.Err() != nil {
				stopErr = err

				break
			}

			failures = append(failures, err)

			continue
		}

		if result != nil && len(result.Banners) < result.Total {
			slog.WarnContext(
				ctx,
				"A network has more services in Shodan than a search reads, so only the first of them were.",
				slog.Group(
					"network_range",
					slog.String("network", network),
					slog.Int("shodan_services_read", len(result.Banners)),
					slog.Int("shodan_services", result.Total),
				),
			)
		}
	}

	found := finder.sightingDomains(walk, banners, pointers)

	if stopErr != nil {
		return found, stopErr
	}

	if searched > 0 && len(failures) == searched {
		return found, fmt.Errorf("every shodan search failed: %w", errors.Join(failures...))
	}

	for _, err := range failures {
		slog.ErrorContext(altshiftContext.WithError(ctx, err), "An error occurred when searching Shodan for a network.")
	}

	return found, nil
}

// sightingDomains turns what Shodan saw into domains, an address at a time. pointers are the names
// each address's reverse DNS gives, as the walk read them.
func (finder *Finder) sightingDomains(
	walk *networkWalk,
	banners []*shodan.Banner,
	pointers map[netip.Addr][]string,
) []*Domain {
	sightings := make(map[netip.Addr]*shodanSighting)

	for _, banner := range banners {
		if banner == nil {
			continue
		}

		address, err := netip.ParseAddr(banner.IpString)
		if err != nil {
			continue
		}
		address = address.Unmap()

		// Shodan answers for the network it was asked about, but a part somebody refused is not
		// to be attributed whatever answers for it.
		network := walk.networkOf(address)
		if network == "" {
			continue
		}

		sighting, ok := sightings[address]
		if !ok {
			sighting = &shodanSighting{
				network:          network,
				certificateNames: make(map[string]struct{}),
				certificates:     make(map[string]int),
			}
			sightings[address] = sighting
		}

		sighting.hostnames = append(sighting.hostnames, banner.Names()...)

		for _, name := range banner.CertificateNames() {
			sighting.certificateNames[name] = struct{}{}

			parts := domain_parts.New(name)
			if parts == nil || parts.RegisteredDomain == "" || parts.TopLevelDomain == "" {
				continue
			}

			registered := parts.RegisteredDomain
			if port, seen := sighting.certificates[registered]; !seen || banner.Port < port {
				sighting.certificates[registered] = banner.Port
			}
		}
	}

	addresses := slices.SortedFunc(maps.Keys(sightings), netip.Addr.Compare)
	found := make([]*Domain, 0)

	for _, address := range addresses {
		sighting, ok := sightings[address]
		if !ok || sighting == nil {
			continue
		}

		certified := slices.Sorted(maps.Keys(sighting.certificates))

		// An address everyone is on says nothing about who owns what, whichever way it said so.
		if len(registeredDomainNames(slices.Concat(sighting.hostnames, certified))) > finder.sharedHostingDomainLimit() {
			continue
		}

		// The names its reverse DNS gives are that method's, and were attributed as it. The names on a
		// certificate it presented are the certificate's: Shodan adds them to the names it knows the
		// address by, so they are no name resolving to it.
		ownPointers := pointers[address]
		named := registeredDomainNames(slices.DeleteFunc(slices.Clone(sighting.hostnames), func(name string) bool {
			_, certified := sighting.certificateNames[name]

			return certified || slices.Contains(ownPointers, name)
		}))

		slices.Sort(named)
		for _, name := range named {
			if providersOwn(name) {
				continue
			}

			found = append(found, &Domain{
				Domain:           name,
				RegisteredDomain: name,
				Inferences: []*inference.Inference{
					inference.New(MethodReverseIp, ReverseIpConfidence, sighting.network, address.String()),
				},
			})
		}

		for _, name := range certified {
			if providersOwn(name) {
				continue
			}

			found = append(found, &Domain{
				Domain:           name,
				RegisteredDomain: name,
				Inferences: []*inference.Inference{
					inference.New(
						MethodCertificate,
						CertificateConfidence,
						sighting.network,
						net.JoinHostPort(address.String(), strconv.Itoa(sighting.certificates[name])),
					),
				},
			})
		}
	}

	return found
}

// ReverseNetwork finds the domains a network's addresses lead to: the names its addresses are given
// in reverse DNS, and the domains the reverse-IP lookup says each address serves.
//
// Where the finder has a Shodan key, it also reads what Shodan's crawlers saw in the network: the
// names each address they found a service on is known by, attributed as reverse IP, and the names on
// the certificates those services presented. That is one search for the whole network rather than a
// lookup per address, and reaches the addresses the reverse-IP budget does not.
//
// The two are one walk because the first decides what the second is spent on. Reverse DNS is free
// and is read for every address; the reverse-IP lookup is metered, so a network no larger than
// MaxNetworkAddresses is asked about whole, and a larger one only at its addresses with a name --
// the ones somebody bothered to name being the likelier to serve something -- and only the first
// MaxNetworkAddresses of those. An address serving more domains than the shared-hosting limit is
// discarded as it is for a domain's own addresses.
//
// Only IPv4 is walked: the reverse-IP lookup takes nothing else, and an IPv6 network is too large to
// read the reverse DNS of address by address. A network larger than MaxSweepAddresses is not walked
// either, being a provider's allocation rather than a party's network. Both come back empty.
//
// The domains come back alongside an error rather than instead of it. The allowance running out
// stops the walk and is returned as an error, wrapping hackertarget.ErrQuotaExceeded, with what was
// found before it, and so does the key being refused, wrapping hackertarget.ErrInvalidKey; every
// reverse-IP lookup failing is an error too, with what reverse DNS found. Shodan refusing its key,
// wrapping shodan.ErrRefused (and shodan.ErrInvalidKey for a key it does not know), or every Shodan
// search failing, is returned joined with those. A caller recording that a network was searched
// should not record it on any of these.
func (finder *Finder) ReverseNetwork(
	ctx context.Context,
	network string,
	options ...fetch_config.Option,
) ([]*Domain, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if finder == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("finder"))
	}

	if strings.TrimSpace(network) == "" {
		return nil, nil
	}

	return finder.ReverseNetworks(ctx, []string{network}, options...)
}

// ReverseNetworks is ReverseNetwork over the pieces of one network, walked as the network would be:
// what is left of a range once the parts of it somebody refused are cut out.
//
// The pieces share one budget, of MaxNetworkAddresses reverse-IP lookups, and one limit, of
// MaxSweepAddresses addresses read in all. Walked one at a time, every piece would have a budget of
// its own, and a /22 cut into ten pieces would spend ten budgets of a daily allowance. A piece inside
// another is walked once, and an IPv6 one not at all. Each reason names the piece its address is in.
func (finder *Finder) ReverseNetworks(
	ctx context.Context,
	networks []string,
	options ...fetch_config.Option,
) ([]*Domain, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if finder == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("finder"))
	}

	walk, err := newWalk(networks)
	if err != nil {
		return nil, fmt.Errorf("new walk: %w", err)
	}

	if walk.size == 0 {
		return []*Domain{}, nil
	}

	if limit := finder.maxSweepAddresses(); walk.size > limit {
		slog.WarnContext(
			ctx,
			"A network is too large to walk address by address, so its reverse DNS and reverse IP were not read.",
			slog.Group(
				"network_range",
				slog.Any("networks", walk.labels),
				slog.Int("addresses", walk.size),
				slog.Int("limit", limit),
			),
		)

		return []*Domain{}, nil
	}

	addresses := walk.addresses()

	names := finder.pointers(ctx, addresses)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	found := reverseDnsDomains(walk, addresses, names)

	fetchOptions := slices.Concat(finder.config.FetchOptions, options)

	var shodanErr error
	if finder.ShodanConfigured() {
		var sighted []*Domain
		sighted, shodanErr = finder.shodanDomains(ctx, walk, names, fetchOptions)
		found = append(found, sighted...)
	}

	// Cancelled during the searches: the walk goes no further, and the searches that stopped for it
	// have said so already.
	if err := ctx.Err(); err != nil {
		if shodanErr != nil {
			return Merge(found...), shodanErr
		}

		return Merge(found...), fmt.Errorf("context err: %w", err)
	}

	targets := addresses
	if limit := finder.maxNetworkAddresses(); len(addresses) > limit {
		named := make([]netip.Addr, 0, len(names))
		for _, address := range addresses {
			if _, ok := names[address]; ok {
				named = append(named, address)
			}
		}

		if len(named) > limit {
			slog.WarnContext(
				ctx,
				"A network has more named addresses than the reverse-IP lookup may be asked about, so only the first of them were.",
				slog.Group(
					"network_range",
					slog.Any("networks", walk.labels),
					slog.Int("named_addresses", len(named)),
					slog.Int("limit", limit),
				),
			)

			named = named[:limit]
		}

		targets = named
	}

	if !finder.ReverseIpConfigured() {
		// A failed Shodan search is what a caller hears of rather than the missing key: one that
		// knows it gave no key passes over that error, and would pass over the failure with it.
		if shodanErr != nil {
			return Merge(found...), shodanErr
		}

		return Merge(found...), altshiftErrors.NewWithTrace(empty_error.New("hackertarget api key"))
	}

	reversed, err := finder.reverseIpAddresses(ctx, walk, targets, fetchOptions)

	return Merge(append(found, reversed...)...), errors.Join(shodanErr, err)
}

// ShodanConfigured reports whether the finder has a key for Shodan, without which a network search
// does not ask it.
func (finder *Finder) ShodanConfigured() bool {
	return finder != nil && finder.config.ShodanApiKey != ""
}

// ReverseIpConfigured reports whether the finder has a key for the reverse-IP lookup. Without one,
// ReverseNetwork reads reverse DNS alone and says so with an error, which a caller that knows it was
// given no key has no reason to report.
func (finder *Finder) ReverseIpConfigured() bool {
	return finder != nil && finder.config.HackerTargetApiKey != ""
}

// reverseIpAddresses asks the reverse-IP lookup about each address, a few at a time, and stops when
// the allowance runs out or the key is refused.
func (finder *Finder) reverseIpAddresses(
	ctx context.Context,
	walk *networkWalk,
	addresses []netip.Addr,
	fetchOptions []fetch_config.Option,
) ([]*Domain, error) {
	if len(addresses) == 0 {
		return nil, nil
	}

	apiKey := finder.config.HackerTargetApiKey

	var gathered results

	// A group that cancels on the first error, and only the allowance running out or the key being
	// refused is returned as one: every call after either would be refused the same way, while any
	// other failure is one address's.
	group, groupCtx := altshiftErrgroup.WithContext(ctx)
	group.SetLimit(reverseIpConcurrency)

	for _, address := range addresses {
		if groupCtx.Err() != nil {
			break
		}

		group.Go(func() error {
			names, err := finder.hackerTarget.QueryReverseIp(groupCtx, net.IP(address.AsSlice()), apiKey, fetchOptions...)
			if err != nil {
				if errors.Is(err, hackertarget.ErrQuotaExceeded) || errors.Is(err, hackertarget.ErrInvalidKey) {
					return err
				}

				// Cut short because another call found the allowance spent or the key refused, which
				// is that call's failure rather than this one's.
				if groupCtx.Err() != nil {
					return nil
				}

				gathered.record(altshiftErrors.New(fmt.Errorf("query reverse ip: %w", err), address.String()))

				return nil
			}

			gathered.collect(finder.addressDomains(names, "", walk.networkOf(address), address.String()))

			return nil
		})
	}

	stopErr := group.Wait()

	// A walk the caller cancelled is not a walk that found little: the calls it cut short were
	// passed over above as another's failure.
	if err := ctx.Err(); err != nil {
		return gathered.domains, fmt.Errorf("context err: %w", err)
	}

	// Read without the lock: the calls have been waited for.
	for _, err := range gathered.failures {
		slog.ErrorContext(
			altshiftContext.WithError(ctx, err),
			"An error occurred when looking up an address's other domains.",
		)
	}

	if stopErr != nil {
		return gathered.domains, altshiftErrors.New(fmt.Errorf("query reverse ip: %w", stopErr), walk.labels)
	}

	if len(gathered.failures) == len(addresses) {
		return gathered.domains, altshiftErrors.New(
			fmt.Errorf("every reverse ip lookup failed: %w", errors.Join(gathered.failures...)),
			walk.labels,
		)
	}

	return gathered.domains, nil
}
