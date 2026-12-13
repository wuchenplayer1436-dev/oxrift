use std::{
    borrow::Cow,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use proxy_config::{PortSpec, Routing, Selector, SniffProtocol};
use regex::{RegexSet, RegexSetBuilder};

use super::{
    RouteTarget,
    geodata::{Category, GeoData, Kind, Snapshot},
    rule_sets::{RuleSets, Snapshot as RuleSnapshot},
};
use crate::{
    dns::Resolver,
    protocol::{Destination, address::Host},
};

pub(super) struct CompiledRouting {
    rules: Vec<(Matcher, Arc<str>)>,
    default_outbound: Arc<str>,
    resolve_destination: bool,
    geodata: Option<Arc<GeoData>>,
    rule_sets: Option<Arc<RuleSets>>,
}

impl CompiledRouting {
    pub fn new(config: Routing, geodata: &Arc<GeoData>, rule_sets: &Arc<RuleSets>) -> Result<Self> {
        let rules: Vec<_> = config
            .rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                let matcher = Matcher::new(rule.selector, 0, geodata, rule_sets)
                    .with_context(|| format!("routing.rules[{index}].match"))?;
                Ok((matcher, rule.outbound.into()))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            geodata: rules
                .iter()
                .any(|(matcher, _)| matcher.uses_geodata())
                .then(|| Arc::clone(geodata)),
            rule_sets: (!rule_sets.is_empty()).then(|| rule_sets.clone()),
            rules,
            default_outbound: config.default_outbound.into(),
            resolve_destination: config.resolve_destination,
        })
    }

    pub async fn outbound(
        &self,
        inbound: &str,
        source: SocketAddr,
        network: &str,
        target: RouteTarget<'_>,
        resolver: &Resolver,
    ) -> Choice<'_> {
        let geo = self.geodata.as_ref().map(|data| data.snapshot());
        let sets = self.rule_sets.as_ref().map(|sets| sets.snapshot());
        let mut request = Request::new(
            inbound,
            source,
            target.destination,
            network,
            self.resolve_destination,
        );
        if let Some(sniffed) = target.sniffed {
            request.sniffed_protocol = Some(sniffed.protocol);
            if let Some(domain) = sniffed.domain.as_deref()
                && (!sniffed.outer_name || request.domain.is_none())
            {
                request.domain = Some(Cow::Borrowed(domain));
            }
        }
        request.geodata = geo.as_deref().map(Arc::as_ref);
        request.rule_sets = sets.as_deref().map(Arc::as_ref);
        let mut resolved = None;
        for (matcher, outbound) in &self.rules {
            match matcher.matches(&request) {
                Match::Yes => return Choice::unresolved(outbound),
                Match::No => continue,
                Match::NeedsAddress => {}
            }
            let addresses = match &resolved {
                Some(addresses) => addresses,
                None => {
                    let Host::Domain(domain) = &target.destination.host else {
                        unreachable!("only a domain needs address resolution")
                    };
                    let mut addresses = resolver
                        .routing_addresses(domain, target.destination.port)
                        .await
                        .unwrap_or_default();
                    if let Some(ipv4) = target.ipv4 {
                        addresses.retain(|address| address.is_ipv4() == ipv4);
                    }
                    resolved.insert(addresses)
                }
            };
            // Domain conditions and every IP condition in the rule see the same candidate.
            let addresses: Vec<_> = addresses
                .iter()
                .copied()
                .filter(|address| {
                    let candidate = Request {
                        address: Address::Known(address.ip().to_canonical()),
                        ..request.borrowed()
                    };
                    matcher.matches(&candidate) == Match::Yes
                })
                .collect();
            if !addresses.is_empty() {
                return Choice {
                    outbound,
                    addresses,
                };
            }
        }
        Choice::unresolved(&self.default_outbound)
    }
}

pub(super) struct Choice<'a> {
    pub outbound: &'a Arc<str>,
    pub addresses: Vec<SocketAddr>,
}

impl<'a> Choice<'a> {
    fn unresolved(outbound: &'a Arc<str>) -> Self {
        Self {
            outbound,
            addresses: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum Address {
    Absent,
    Unknown,
    Known(IpAddr),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Match {
    No,
    NeedsAddress,
    Yes,
}

impl Match {
    fn and(self, right: impl FnOnce() -> Self) -> Self {
        match self {
            Self::No => Self::No,
            Self::Yes => right(),
            Self::NeedsAddress => match right() {
                Self::No => Self::No,
                _ => Self::NeedsAddress,
            },
        }
    }

    fn or(self, right: impl FnOnce() -> Self) -> Self {
        match self {
            Self::Yes => Self::Yes,
            Self::No => right(),
            Self::NeedsAddress => match right() {
                Self::Yes => Self::Yes,
                _ => Self::NeedsAddress,
            },
        }
    }

    fn negate(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::NeedsAddress => Self::NeedsAddress,
        }
    }
}

impl From<bool> for Match {
    fn from(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

struct Request<'a> {
    inbound: &'a str,
    source: SocketAddr,
    port: u16,
    domain: Option<Cow<'a, str>>,
    address: Address,
    network: &'a str,
    sniffed_protocol: Option<SniffProtocol>,
    geodata: Option<&'a Snapshot>,
    rule_sets: Option<&'a RuleSnapshot>,
}

impl<'a> Request<'a> {
    fn new(
        inbound: &'a str,
        source: SocketAddr,
        target: &'a Destination,
        network: &'a str,
        resolve_destination: bool,
    ) -> Self {
        let (domain, address) = match &target.host {
            Host::Domain(domain) => {
                if let Ok(ip) = domain.trim_matches(['[', ']']).parse::<IpAddr>() {
                    // Treat IP literals sent inside a domain field as canonical IPs so they
                    // cannot bypass ip_cidrs / geoip rules when resolve_destination is false.
                    (None, Address::Known(ip.to_canonical()))
                } else {
                    let address = if resolve_destination {
                        Address::Unknown
                    } else {
                        Address::Absent
                    };
                    (Some(normalize_domain(domain)), address)
                }
            }
            Host::Ip(ip) => (None, Address::Known(ip.to_canonical())),
        };
        Self {
            inbound,
            source,
            port: target.port,
            domain,
            address,
            network,
            sniffed_protocol: None,
            geodata: None,
            rule_sets: None,
        }
    }

    fn borrowed(&self) -> Request<'_> {
        Request {
            domain: self.domain.as_deref().map(Cow::Borrowed),
            ..*self
        }
    }

    fn match_address<T>(&self, items: &[T], mut matches: impl FnMut(&T, IpAddr) -> bool) -> Match {
        if items.is_empty() {
            return Match::Yes;
        }
        match self.address {
            Address::Absent => Match::No,
            Address::Unknown => Match::NeedsAddress,
            Address::Known(ip) => items.iter().any(|item| matches(item, ip)).into(),
        }
    }
}

pub(crate) fn normalize_domain(domain: &str) -> Cow<'_, str> {
    let domain = domain.trim_end_matches('.');
    if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

struct Matcher {
    domains: DomainMatcher,
    rule_set: Vec<String>,
    ip_cidrs: Vec<IpRange>,
    source_ip_cidrs: Vec<IpRange>,
    geodata: Option<Box<GeoConditions>>,
    destination_ports: Vec<RangeInclusive<u16>>,
    source_ports: Vec<RangeInclusive<u16>>,
    network: Option<String>,
    sniffed_protocols: Vec<SniffProtocol>,
    inbounds: Vec<String>,
    and: Vec<Matcher>,
    or: Vec<Matcher>,
    not: Option<Box<Matcher>>,
}

impl Matcher {
    fn new(
        selector: Selector,
        depth: usize,
        geodata: &GeoData,
        rule_sets: &RuleSets,
    ) -> Result<Self> {
        rule_sets
            .validate_references(&selector.rule_set)
            .context("rule_set")?;
        ensure!(depth < 32, "routing condition nesting exceeds 32 levels");
        ensure!(
            selector
                .network
                .as_deref()
                .is_none_or(|value| matches!(value, "tcp" | "udp")),
            "network must be tcp or udp"
        );
        let geo = if selector.geosite.is_empty()
            && selector.geoip.is_empty()
            && selector.source_geoip.is_empty()
        {
            None
        } else {
            Some(Box::new(GeoConditions {
                sites: geo_categories(geodata, Kind::Site, &selector.geosite).context("geosite")?,
                targets: geo_categories(geodata, Kind::Ip, &selector.geoip).context("geoip")?,
                sources: geo_categories(geodata, Kind::Ip, &selector.source_geoip)
                    .context("source_geoip")?,
            }))
        };
        Ok(Self {
            geodata: geo,
            rule_set: selector.rule_set,
            domains: DomainMatcher::new(
                selector.domains,
                selector.domain_suffixes,
                selector.domain_keywords,
                selector.domain_wildcards,
                selector.domain_regexes,
            )?,
            ip_cidrs: IpRange::list(selector.ip_cidrs).context("ip_cidrs")?,
            source_ip_cidrs: IpRange::list(selector.source_ip_cidrs).context("source_ip_cidrs")?,
            destination_ports: port_ranges(selector.destination_ports)
                .context("destination_ports")?,
            source_ports: port_ranges(selector.source_ports).context("source_ports")?,
            network: selector.network,
            sniffed_protocols: selector.sniffed_protocols,
            inbounds: selector.inbounds,
            and: Self::group(selector.and, "and", depth, geodata, rule_sets)?,
            or: Self::group(selector.or, "or", depth, geodata, rule_sets)?,
            not: selector
                .not
                .map(|selector| Self::new(*selector, depth + 1, geodata, rule_sets).map(Box::new))
                .transpose()
                .context("not")?,
        })
    }

    fn group(
        selectors: Option<Vec<Selector>>,
        name: &str,
        depth: usize,
        geodata: &GeoData,
        rule_sets: &RuleSets,
    ) -> Result<Vec<Self>> {
        let Some(selectors) = selectors else {
            return Ok(Vec::new());
        };
        ensure!(
            !selectors.is_empty(),
            "{name} requires at least one condition"
        );
        selectors
            .into_iter()
            .enumerate()
            .map(|(index, selector)| {
                Self::new(selector, depth + 1, geodata, rule_sets)
                    .with_context(|| format!("{name}[{index}]"))
            })
            .collect()
    }

    fn uses_geodata(&self) -> bool {
        self.geodata.is_some()
            || self.and.iter().chain(&self.or).any(Self::uses_geodata)
            || self.not.as_deref().is_some_and(Self::uses_geodata)
    }

    fn matches(&self, request: &Request<'_>) -> Match {
        let immediate = self
            .network
            .as_deref()
            .is_none_or(|network| network == request.network)
            && optional_match(&self.inbounds, |name| name == request.inbound)
            && optional_match(&self.destination_ports, |range| {
                range.contains(&request.port)
            })
            && optional_match(&self.source_ports, |range| {
                range.contains(&request.source.port())
            })
            && optional_match(&self.source_ip_cidrs, |range| {
                range.contains(request.source.ip().to_canonical())
            })
            && optional_match(&self.sniffed_protocols, |protocol| {
                Some(*protocol) == request.sniffed_protocol
            })
            && self.matches_domain(request);
        if !immediate {
            return Match::No;
        }
        let mut result = request.match_address(&self.ip_cidrs, |range, ip| range.contains(ip));
        if let Some(geo) = &self.geodata {
            result = result.and(|| geo.matches(request));
        }
        for matcher in &self.and {
            result = result.and(|| matcher.matches(request));
            if result == Match::No {
                return Match::No;
            }
        }
        if !self.or.is_empty() {
            result = result.and(|| {
                let mut any = Match::No;
                for matcher in &self.or {
                    any = any.or(|| matcher.matches(request));
                    if any == Match::Yes {
                        break;
                    }
                }
                any
            });
        }
        result.and(|| {
            self.not
                .as_ref()
                .map_or(Match::Yes, |matcher| matcher.matches(request).negate())
        })
    }

    fn matches_domain(&self, request: &Request<'_>) -> bool {
        let Some(domain) = request.domain.as_deref() else {
            return self.domains.is_empty() && self.rule_set.is_empty();
        };
        self.domains.matches(domain)
            && optional_match(&self.rule_set, |name| {
                request
                    .rule_sets
                    .expect("validated rule provider")
                    .matches(name, domain)
            })
    }
}

struct GeoConditions {
    sites: Vec<Arc<Category>>,
    targets: Vec<Arc<Category>>,
    sources: Vec<Arc<Category>>,
}

impl GeoConditions {
    fn matches(&self, request: &Request<'_>) -> Match {
        let snapshot = request.geodata.expect("Geo conditions require a snapshot");
        let immediate = optional_match(&self.sites, |key| {
            request
                .domain
                .as_deref()
                .is_some_and(|domain| snapshot.domain(key, domain))
        }) && optional_match(&self.sources, |key| {
            snapshot.ip(key, request.source.ip().to_canonical())
        });
        Match::from(immediate)
            .and(|| request.match_address(&self.targets, |key, ip| snapshot.ip(key, ip)))
    }
}

pub(crate) fn geo_categories(
    loader: &GeoData,
    kind: Kind,
    names: &[String],
) -> Result<Vec<Arc<Category>>> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            loader
                .resolve(kind, name)
                .with_context(|| format!("entry [{index}]"))
        })
        .collect()
}

fn optional_match<T>(items: &[T], matches: impl FnMut(&T) -> bool) -> bool {
    items.is_empty() || items.iter().any(matches)
}

pub(crate) struct DomainMatcher {
    exact: Vec<String>,
    suffixes: Vec<String>,
    keywords: Vec<String>,
    wildcards: Option<RegexSet>,
    regexes: Option<RegexSet>,
}

impl DomainMatcher {
    pub(crate) fn new(
        exact: Vec<String>,
        suffixes: Vec<String>,
        keywords: Vec<String>,
        wildcards: Vec<String>,
        regexes: Vec<String>,
    ) -> Result<Self> {
        let domains = |names: Vec<String>| -> Result<_> {
            names
                .iter()
                .map(|name| {
                    let name = normalize_domain(name);
                    ensure!(!name.is_empty(), "empty domain name");
                    Ok(name.into_owned())
                })
                .collect::<Result<Vec<_>>>()
        };
        ensure!(
            keywords.iter().all(|keyword| !keyword.is_empty()),
            "empty domain_keywords entry"
        );
        ensure!(
            wildcards.iter().all(|pattern| !pattern.is_empty()),
            "empty domain_wildcards entry"
        );
        ensure!(
            regexes.iter().all(|pattern| !pattern.is_empty()),
            "empty domain_regexes entry"
        );
        Ok(Self {
            exact: domains(exact).context("domains")?,
            suffixes: domains(suffixes).context("domain_suffixes")?,
            keywords: keywords
                .into_iter()
                .map(|keyword| keyword.to_ascii_lowercase())
                .collect(),
            wildcards: compile_regexes(wildcards.iter().map(|pattern| wildcard_regex(pattern)))
                .context("domain_wildcards")?,
            regexes: compile_regexes(regexes.into_iter()).context("domain_regexes")?,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffixes.is_empty()
            && self.keywords.is_empty()
            && self.wildcards.is_none()
            && self.regexes.is_none()
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        optional_match(&self.exact, |candidate| domain == candidate)
            && optional_match(&self.suffixes, |suffix| {
                domain == suffix
                    || domain
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            && optional_match(&self.keywords, |keyword| domain.contains(keyword))
            && self
                .wildcards
                .as_ref()
                .is_none_or(|set| set.is_match(domain))
            && self.regexes.as_ref().is_none_or(|set| set.is_match(domain))
    }
}

fn compile_regexes(patterns: impl Iterator<Item = String>) -> Result<Option<RegexSet>> {
    let mut patterns = patterns.peekable();
    if patterns.peek().is_none() {
        return Ok(None);
    }
    Ok(Some(
        RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .build()?,
    ))
}

pub(super) fn wildcard_regex(pattern: &str) -> String {
    let mut regex = String::from(r"\A");
    for character in pattern.trim_end_matches('.').chars() {
        match character {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            literal => regex.push_str(&regex::escape(literal.encode_utf8(&mut [0; 4]))),
        }
    }
    regex.push_str(r"\z");
    regex
}

pub(crate) enum IpRange {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpRange {
    pub(crate) fn list(entries: Vec<String>) -> Result<Vec<Self>> {
        entries
            .into_iter()
            .map(|text| Self::parse(&text).with_context(|| format!("invalid IP or CIDR {text}")))
            .collect()
    }

    fn parse(text: &str) -> Result<Self> {
        let (address, prefix) = text
            .split_once('/')
            .map_or((text, None), |(ip, length)| (ip, Some(length)));
        let address: IpAddr = address.parse()?;
        let prefix: u32 = prefix
            .map(str::parse)
            .transpose()?
            .unwrap_or(if address.is_ipv4() { 32 } else { 128 });
        match address {
            IpAddr::V4(ip) => {
                ensure!(prefix <= 32, "IPv4 prefix exceeds 32");
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                Ok(Self::V4 {
                    network: u32::from(ip) & mask,
                    mask,
                })
            }
            IpAddr::V6(ip) => {
                ensure!(prefix <= 128, "IPv6 prefix exceeds 128");
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                Ok(Self::V6 {
                    network: u128::from(ip) & mask,
                    mask,
                })
            }
        }
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *network,
            (Self::V6 { network, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
            _ => false,
        }
    }
}

pub(super) fn port_ranges(specs: Vec<PortSpec>) -> Result<Vec<RangeInclusive<u16>>> {
    specs
        .into_iter()
        .map(|spec| {
            let (start, end) = match spec {
                PortSpec::Port(port) => (port, port),
                PortSpec::Range(text) => {
                    let (start, end) = text.split_once('-').unwrap_or((&text, &text));
                    (start.trim().parse()?, end.trim().parse()?)
                }
            };
            ensure!(
                start != 0 && start <= end,
                "port range must be ordered and within 1–65535"
            );
            Ok(start..=end)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_config::Rule;

    #[tokio::test]
    async fn ipv4_mapped_ipv6_destination_matches_ipv4_block_cidr() {
        let routing = Routing {
            default_outbound: "direct".into(),
            resolve_destination: false,
            sniff: None,
            rules: vec![Rule {
                selector: Selector {
                    domains: Vec::new(),
                    domain_suffixes: Vec::new(),
                    domain_keywords: Vec::new(),
                    domain_wildcards: Vec::new(),
                    domain_regexes: Vec::new(),
                    ip_cidrs: vec!["127.0.0.0/8".into(), "169.254.0.0/16".into()],
                    source_ip_cidrs: Vec::new(),
                    geosite: Vec::new(),
                    rule_set: Vec::new(),
                    geoip: Vec::new(),
                    source_geoip: Vec::new(),
                    destination_ports: Vec::new(),
                    source_ports: Vec::new(),
                    network: None,
                    sniffed_protocols: Vec::new(),
                    inbounds: Vec::new(),
                    and: None,
                    or: None,
                    not: None,
                },
                outbound: "block".into(),
            }],
        };
        let compiled =
            CompiledRouting::new(routing, &Arc::default(), &Arc::new(RuleSets::default())).unwrap();
        let resolver = Resolver::default();
        let source: SocketAddr = "203.0.113.10:12345".parse().unwrap();

        for mapped in ["::ffff:127.0.0.1", "::ffff:169.254.169.254"] {
            let target = Destination {
                host: Host::Ip(mapped.parse().unwrap()),
                port: 80,
            };
            let choice = compiled
                .outbound(
                    "in",
                    source,
                    "tcp",
                    RouteTarget {
                        destination: &target,
                        ipv4: None,
                        sniffed: None,
                    },
                    &resolver,
                )
                .await;
            assert_eq!(
                choice.outbound.as_ref(),
                "block",
                "failed to block {mapped}"
            );
        }

        for smuggled in ["127.0.0.1", "::ffff:127.0.0.1", "[::ffff:169.254.169.254]"] {
            let target = Destination {
                host: Host::Domain(smuggled.into()),
                port: 80,
            };
            let choice = compiled
                .outbound(
                    "in",
                    source,
                    "tcp",
                    RouteTarget {
                        destination: &target,
                        ipv4: None,
                        sniffed: None,
                    },
                    &resolver,
                )
                .await;
            assert_eq!(
                choice.outbound.as_ref(),
                "block",
                "failed to block smuggled IP {smuggled}"
            );
        }
    }
}
