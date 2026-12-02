use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

use base64::Engine;
use futures_util::{StreamExt, stream};
use hickory_client::proto::rr::{RData, RecordType};
use reqwest::{Method, Url};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{autoconfig, autodiscover, dav, dns, http, input, microsoft365, report, tcp};

#[derive(Clone, Default)]
pub struct Result {
    pub(super) report: report::Report,
    pub(super) pending: Vec<Pending>,
}

#[derive(Clone)]
pub enum Progress {
    Snapshot(Result),
    Probe(report::Probe),
}

pub(super) struct Authentication {
    username: String,
    password: String,
    domains: Vec<String>,
    sensitive: Vec<String>,
}

impl Authentication {
    pub(super) fn new(username: String, password: String, domains: Vec<String>) -> Self {
        let sensitive = if password.is_empty() {
            Vec::new()
        } else {
            vec![
                password.clone(),
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}")),
                encoded(&password),
            ]
        };
        Self {
            username,
            password,
            domains,
            sensitive,
        }
    }

    pub(super) fn approves(&self, url: &Url) -> bool {
        url.scheme() == "https"
            && !self.username.is_empty()
            && !self.password.is_empty()
            && microsoft365::approval_domain(url).is_some_and(|host| {
                let host = host.trim_end_matches('.');
                self.domains.iter().any(|domain| {
                    host.eq_ignore_ascii_case(domain)
                        || host
                            .to_ascii_lowercase()
                            .ends_with(&format!(".{}", domain.to_ascii_lowercase()))
                })
            })
    }

    fn approve(
        &self,
        request: &http::Request,
    ) -> std::result::Result<Option<http::Approved>, http::Error> {
        if self.approves(request.url()) {
            http::Approved::new(
                request.clone(),
                self.username.clone(),
                self.password.clone(),
            )
            .map(Some)
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone)]
pub struct Pending {
    pub(super) id: u64,
    pub(super) source: u64,
    pub(super) request: http::Request,
    pub(super) kind: Kind,
    pub(super) mailbox: Option<String>,
    pub(super) redirects: Vec<report::Redirect>,
}

#[derive(Clone)]
pub(super) enum Kind {
    Autoconfig,
    Autodiscover { mobile: bool },
    Dav(report::Service),
    RedirectProbe,
    Microsoft365,
}

impl Pending {
    pub(super) fn url(&self) -> &Url {
        self.request.url()
    }
    pub(super) fn name(&self) -> String {
        self.kind.label().into()
    }
}

impl Kind {
    fn service(&self) -> Option<report::Service> {
        match self {
            Self::Dav(service) => Some(service.clone()),
            Self::Microsoft365 => Some(report::Service::Ews),
            Self::Autodiscover { mobile: true } => Some(report::Service::ActiveSync),
            Self::Autoconfig | Self::Autodiscover { mobile: false } | Self::RedirectProbe => None,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Autoconfig => "Thunderbird Autoconfig",
            Self::Autodiscover { mobile: false } => "Autodiscover (Outlook POX)",
            Self::Autodiscover { mobile: true } => "Autodiscover (MobileSync)",
            Self::Dav(report::Service::CalDav) => "CalDAV discovery",
            Self::Dav(_) => "CardDAV discovery",
            Self::RedirectProbe => "Autodiscover HTTP redirect",
            Self::Microsoft365 => "Microsoft 365 discovery",
        }
    }
}

struct Job {
    source: report::Source,
    request: Option<http::Request>,
    kind: Kind,
    mailbox: Option<String>,
}

struct Queue {
    waiting: Vec<Option<Job>>,
    ready: VecDeque<usize>,
    parents: BTreeMap<usize, Vec<usize>>,
    completed: BTreeSet<usize>,
    sources: Vec<report::Source>,
}

impl Queue {
    fn new(jobs: Vec<Job>) -> Self {
        let mut parents = BTreeMap::new();
        for (index, job) in jobs.iter().enumerate() {
            if !matches!(job.kind, Kind::RedirectProbe) {
                continue;
            }
            let Some(request) = &job.request else {
                continue;
            };
            if request.url().scheme() != "http" {
                continue;
            }
            let mut primary_url = request.url().clone();
            if primary_url.set_scheme("https").is_err() {
                continue;
            }
            let primaries: Vec<_> = jobs
                .iter()
                .enumerate()
                .filter_map(|(primary, candidate)| {
                    let same_kind = matches!(candidate.kind, Kind::Autodiscover { .. });
                    (same_kind
                        && candidate
                            .request
                            .as_ref()
                            .is_some_and(|request| request.url() == &primary_url))
                    .then_some(primary)
                })
                .collect();
            if !primaries.is_empty() {
                parents.insert(index, primaries);
            }
        }
        let mut autoconfig: Vec<_> = jobs
            .iter()
            .enumerate()
            .filter(|(_, job)| job.source.kind == report::Kind::Autoconfig)
            .filter_map(|(index, job)| job.request.as_ref().map(|request| (index, request.url())))
            .collect();
        // Prefer every HTTPS location before sending any plaintext request.
        autoconfig.sort_by_key(|(_, url)| {
            (
                url.scheme() != "https",
                url.path() == "/.well-known/autoconfig/mail/config-v1.1.xml",
            )
        });
        for (position, (index, _)) in autoconfig.iter().enumerate().skip(1) {
            parents.insert(
                *index,
                autoconfig[..position]
                    .iter()
                    .map(|(index, _)| *index)
                    .collect(),
            );
        }
        let mut sources: Vec<_> = jobs.iter().map(|job| job.source.clone()).collect();
        for index in parents.keys() {
            // Deferred locations stay hidden until all preferred checks fail.
            sources[*index].status = report::Status::Absent;
        }
        let ready = (0..jobs.len())
            .filter(|index| !parents.contains_key(index))
            .collect();
        Self {
            waiting: jobs.into_iter().map(Some).collect(),
            ready,
            parents,
            completed: BTreeSet::new(),
            sources,
        }
    }

    fn next(&mut self) -> Option<(usize, Job)> {
        while let Some(index) = self.ready.pop_front() {
            if let Some(job) = self.waiting[index].take() {
                self.sources[index] = job.source.clone();
                return Some((index, job));
            }
        }
        None
    }

    fn complete(&mut self, index: usize, branch: &Result, allow_fallback: bool) {
        let found = branch
            .report
            .sources
            .iter()
            .any(|source| source.status == report::Status::Found);
        self.completed.insert(index);
        for (fallback, primaries) in &self.parents {
            if primaries.contains(&index) && self.waiting[*fallback].is_some() {
                if found || !allow_fallback {
                    self.waiting[*fallback] = None;
                } else if primaries
                    .iter()
                    .all(|primary| self.completed.contains(primary))
                {
                    self.ready.push_front(*fallback);
                }
            }
        }
    }
}

struct Srv {
    owner: String,
    service: report::Service,
    target: String,
    port: u16,
    priority: u16,
    weight: u16,
    secure: bool,
    autodiscover: bool,
}

fn specifications() -> [(&'static str, report::Service, bool); 11] {
    [
        ("_submission._tcp", report::Service::Smtp, false),
        ("_submissions._tcp", report::Service::Smtp, true),
        ("_imap._tcp", report::Service::Imap, false),
        ("_imaps._tcp", report::Service::Imap, true),
        ("_pop3._tcp", report::Service::Pop3, false),
        ("_pop3s._tcp", report::Service::Pop3, true),
        ("_caldav._tcp", report::Service::CalDav, false),
        ("_caldavs._tcp", report::Service::CalDav, true),
        ("_carddav._tcp", report::Service::CardDav, false),
        ("_carddavs._tcp", report::Service::CardDav, true),
        (
            "_autodiscover._tcp",
            report::Service::Other("Autodiscover".into()),
            true,
        ),
    ]
}

fn queries(target: &input::Target) -> Vec<(String, RecordType)> {
    let specifications = specifications();
    let mut queries: Vec<_> = specifications
        .iter()
        .map(|(label, _, _)| (format!("{label}.{}.", target.domain()), RecordType::SRV))
        .collect();
    for (label, service, _) in &specifications {
        if matches!(service, report::Service::CalDav | report::Service::CardDav) {
            queries.push((format!("{label}.{}.", target.domain()), RecordType::TXT));
        }
    }
    queries
}

pub(super) fn initial_report(target: &input::Target) -> report::Report {
    let (result, _) = dns_result(&queries(target), &[]);
    result.report
}

fn dns_result(
    queries: &[(String, RecordType)],
    answers: &[Option<dns::Answer>],
) -> (Result, Vec<Srv>) {
    let specifications = specifications();
    let mut result = Result::default();
    let mut next = 1;
    let mut services = Vec::new();
    for (index, (owner, kind)) in queries.iter().enumerate() {
        let answer = answers.get(index).and_then(Option::as_ref);
        let mut source = source(next, &format!("DNS {kind}"), owner, report::Kind::Srv);
        source.service = specifications
            .iter()
            .find(|(label, _, _)| {
                owner
                    .strip_prefix(label)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            })
            .and_then(|(_, service, _)| {
                (!matches!(service, report::Service::Other(_))).then(|| service.clone())
            });
        next += 1;
        match answer {
            Some(answer) => {
                source.details = answer.details.clone();
                source.details.push(format!("DNS owner {}", answer.owner));
                source.status = match &answer.status {
                    dns::Status::Found => report::Status::Found,
                    dns::Status::Absent => report::Status::Absent,
                    dns::Status::Failed(error) => report::Status::Failed(error.clone()),
                    dns::Status::Cancelled => report::Status::Cancelled,
                };
                let mut records: Vec<_> = answer.records.iter().collect();
                records.sort_by_key(|record| record.to_string());
                for record in records {
                    if source.details.len() < 280 {
                        source
                            .details
                            .push(record.to_string().chars().take(512).collect());
                    }
                    if let RData::SRV(record) = record
                        && let Some((_, service, secure)) = specifications.get(index)
                    {
                        let host = record.target().to_utf8();
                        if host == "." {
                            source
                                .details
                                .push("SRV target . explicitly disables this service".into());
                            continue;
                        }
                        let srv = Srv {
                            owner: owner.clone(),
                            service: service.clone(),
                            target: host.trim_end_matches('.').into(),
                            port: record.port(),
                            priority: record.priority(),
                            weight: record.weight(),
                            secure: *secure,
                            autodiscover: index == 10,
                        };
                        let mut candidate = report::Candidate::new(service.clone());
                        candidate.source = source.id;
                        candidate.priority = Some(srv.priority);
                        candidate.weight = Some(srv.weight);
                        candidate.socket_types.push(
                            if srv.secure {
                                "Implicit TLS"
                            } else if matches!(
                                service,
                                report::Service::CalDav | report::Service::CardDav
                            ) {
                                "HTTP (plaintext)"
                            } else {
                                "STARTTLS capability not checked"
                            }
                            .into(),
                        );
                        candidate.endpoint = report::Endpoint::host(&srv.target, srv.port).ok();
                        if candidate.endpoint.is_none() {
                            candidate
                                .notes
                                .push("Invalid advertised hostname or port".into());
                        }
                        if srv.autodiscover {
                            candidate.declaration = report::Declaration::Metadata;
                        }
                        let valid = candidate.endpoint.is_some();
                        add_candidates(&mut result.report, source.id, vec![candidate]);
                        if valid {
                            if services.len() < 256 {
                                services.push(srv);
                            } else {
                                mark_limit(
                                    &mut result.report,
                                    "SRV follow-up target limit reached",
                                );
                            }
                        }
                    }
                }
                if *kind == RecordType::SRV
                    && !answer.records.is_empty()
                    && answer
                        .records
                        .iter()
                        .all(|record| matches!(record, RData::SRV(srv) if srv.target().is_root()))
                {
                    source.status = report::Status::Disabled;
                }
            }
            None => source.status = report::Status::Checking,
        }
        result.report.sources.push(source);
    }
    (result, services)
}

async fn publish(
    updates: &tokio::sync::mpsc::Sender<Progress>,
    cancel: &CancellationToken,
    progress: Progress,
) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        sent = updates.send(progress) => sent.is_ok(),
    }
}

async fn dns_phase(
    target: &input::Target,
    server: std::result::Result<std::net::SocketAddr, String>,
    cancel: &CancellationToken,
    updates: &tokio::sync::mpsc::Sender<Progress>,
) -> Vec<Option<dns::Answer>> {
    let queries = queries(target);
    let mut answers = vec![None; queries.len()];
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            for (index, (owner, _)) in queries.iter().enumerate() {
                answers[index] = Some(dns::Answer {
                    owner: owner.clone(),
                    records: Vec::new(),
                    details: Vec::new(),
                    status: if cancel.is_cancelled() {
                        dns::Status::Cancelled
                    } else {
                        dns::Status::Failed(error.clone())
                    },
                });
            }
            let (result, _) = dns_result(&queries, &answers);
            publish(updates, cancel, Progress::Snapshot(result)).await;
            return answers;
        }
    };
    // These fixed branches share no prerequisites. Poll every initial lookup
    // concurrently and publish the next completion, regardless of record order.
    let mut pending =
        stream::iter(queries.iter().cloned().enumerate().map(
            |(index, (owner, kind))| async move {
                (index, dns::lookup(server, owner, kind, cancel).await)
            },
        ))
        .buffer_unordered(queries.len());
    loop {
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            next = pending.next() => next,
        };
        let Some((index, answer)) = next else {
            break;
        };
        answers[index] = Some(answer);
        let (result, _) = dns_result(&queries, &answers);
        if !publish(updates, cancel, Progress::Snapshot(result)).await {
            cancel.cancel();
            break;
        }
    }
    answers
}

pub(super) async fn run(
    target: input::Target,
    cancel: CancellationToken,
    updates: tokio::sync::mpsc::Sender<Progress>,
    authentication: Authentication,
) -> Result {
    let deadline = Instant::now() + Duration::from_secs(90);
    let queries = queries(&target);
    // Initial plus at most five alias queries per fixed owner/type remains
    // below the 128-request DNS budget.
    let server = tokio::select! {
        _ = cancel.cancelled() => Err("Cancelled".into()),
        server = crate::dns::configured_server() => server.and_then(|server| server.ok_or_else(|| "No configured DNS server".into())),
    };
    let answers = dns_phase(&target, server, &cancel, &updates).await;
    let (mut result, services) = dns_result(&queries, &answers);
    for source in &mut result.report.sources {
        if source.status == report::Status::Checking {
            source.status = if cancel.is_cancelled() {
                report::Status::Cancelled
            } else {
                report::Status::Limited("Public discovery deadline".into())
            };
        }
    }
    let mut jobs = Vec::new();
    let mut next = queries.len() as u64 + 1;
    push_job(
        &mut jobs,
        &mut next,
        microsoft365::url(target.mailbox()),
        Kind::Microsoft365,
        report::Kind::Microsoft365,
        target.mailbox(),
    );
    for (host, path, kind) in [
        (
            format!("autoconfig.{}", target.domain()),
            "/mail/config-v1.1.xml",
            report::Kind::Autoconfig,
        ),
        (
            target.domain().to_owned(),
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            report::Kind::Autoconfig,
        ),
    ] {
        for scheme in ["https", "http"] {
            if let Ok(mut url) = Url::parse(&format!("{scheme}://{host}{path}")) {
                if let Some(mailbox) = target.mailbox() {
                    url.query_pairs_mut().append_pair("emailaddress", mailbox);
                }
                push_job(
                    &mut jobs,
                    &mut next,
                    url,
                    Kind::Autoconfig,
                    kind,
                    target.mailbox(),
                );
            }
        }
    }
    if let Ok(url) = Url::parse(&format!(
        "https://autoconfig.thunderbird.net/v1.1/{}",
        target.domain()
    )) {
        push_job(
            &mut jobs,
            &mut next,
            url,
            Kind::Autoconfig,
            report::Kind::IspDb,
            target.mailbox(),
        );
    }
    for host in [
        target.domain().to_owned(),
        format!("autodiscover.{}", target.domain()),
    ] {
        if let Ok(url) = Url::parse(&format!("https://{host}/autodiscover/autodiscover.xml")) {
            for mobile in [false, true] {
                push_job(
                    &mut jobs,
                    &mut next,
                    url.clone(),
                    Kind::Autodiscover { mobile },
                    report::Kind::Autodiscover,
                    target.mailbox(),
                );
            }
        }
    }
    if let Ok(url) = Url::parse(&format!(
        "http://autodiscover.{}/autodiscover/autodiscover.xml",
        target.domain()
    )) {
        push_job(
            &mut jobs,
            &mut next,
            url,
            Kind::RedirectProbe,
            report::Kind::Autodiscover,
            target.mailbox(),
        );
    }
    for (service, path) in [
        (report::Service::CalDav, "/.well-known/caldav"),
        (report::Service::CardDav, "/.well-known/carddav"),
    ] {
        if let Ok(url) = Url::parse(&format!("https://{}{path}", target.domain())) {
            push_job(
                &mut jobs,
                &mut next,
                url,
                Kind::Dav(service),
                report::Kind::Dav,
                target.mailbox(),
            );
        }
    }
    for srv in services {
        if srv.autodiscover {
            if let Ok(url) = Url::parse(&format!(
                "https://{}:{}/autodiscover/autodiscover.xml",
                srv.target, srv.port
            )) {
                for mobile in [false, true] {
                    push_job(
                        &mut jobs,
                        &mut next,
                        url.clone(),
                        Kind::Autodiscover { mobile },
                        report::Kind::Autodiscover,
                        target.mailbox(),
                    );
                }
            }
        } else if matches!(
            srv.service,
            report::Service::CalDav | report::Service::CardDav
        ) {
            let txt = queries
                .iter()
                .position(|(owner, kind)| owner == &srv.owner && *kind == RecordType::TXT)
                .and_then(|index| answers.get(index))
                .and_then(Option::as_ref);
            let attributes: Vec<_> = txt
                .into_iter()
                .flat_map(|answer| &answer.records)
                .filter_map(|record| match record {
                    RData::TXT(txt) => {
                        Some(txt.txt_data().iter().map(|value| value.to_vec()).collect())
                    }
                    _ => None,
                })
                .collect();
            let path = dav::path(&attributes);
            let fallback = if srv.service == report::Service::CalDav {
                "/.well-known/caldav"
            } else {
                "/.well-known/carddav"
            };
            if let Ok(url) = dav::url(
                &srv.target,
                srv.port,
                srv.secure,
                path.value.as_deref().unwrap_or(fallback),
            ) {
                push_job(
                    &mut jobs,
                    &mut next,
                    url,
                    Kind::Dav(srv.service),
                    report::Kind::Dav,
                    target.mailbox(),
                );
                if let Some(job) = jobs.last_mut() {
                    job.source.details.extend(path.notes);
                    if path.invalid {
                        job.source.status =
                            report::Status::Malformed("Invalid or conflicting DAV TXT path".into());
                        job.request = None;
                    }
                }
            }
        }
    }
    // Reserve one request for every admitted source before distributing redirects.
    // This makes both admission and omission independent of completion order.
    let admitted = jobs.len().min(128);
    let mut allowances = vec![1; admitted];
    let mut remaining = 128 - admitted;
    for _ in 0..5 {
        for allowance in &mut allowances {
            if remaining == 0 {
                break;
            }
            *allowance += 1;
            remaining -= 1;
        }
    }
    let base = result.clone();
    let mut queue = Queue::new(jobs);
    let mut active = futures_util::stream::FuturesUnordered::new();
    let mut completed: BTreeMap<usize, Result> = BTreeMap::new();
    loop {
        while active.len() < 8 {
            let Some((index, job)) = queue.next() else {
                break;
            };
            let allowance = allowances.get(index).copied().unwrap_or(0);
            active.push(run_job(
                index,
                job,
                &target,
                &cancel,
                deadline,
                allowance,
                Some(&authentication),
            ));
        }
        result = base.clone();
        // Source order keeps admission limits and IDs stable as replies arrive.
        for (index, source) in queue.sources.iter().enumerate() {
            if let Some(branch) = completed.get(&index) {
                merge(&mut result, branch.clone());
            } else if !queue.parents.contains_key(&index) || source.status != report::Status::Absent
            {
                result.report.sources.push(source.clone());
            }
        }
        result.report.sources.sort_by_key(|source| source.id);
        if !publish(&updates, &cancel, Progress::Snapshot(result.clone())).await {
            cancel.cancel();
            break;
        }
        let Some((index, branch)) = active.next().await else {
            break;
        };
        queue.complete(
            index,
            &branch,
            !cancel.is_cancelled() && Instant::now() < deadline,
        );
        completed.insert(index, branch);
    }
    drop(active);
    for source in &mut result.report.sources {
        if source.status == report::Status::Checking {
            source.status = if cancel.is_cancelled() {
                report::Status::Cancelled
            } else {
                report::Status::Limited("Public discovery deadline".into())
            };
        }
    }
    guesses(&target, &mut next, &mut result.report);
    publish(&updates, &cancel, Progress::Snapshot(result.clone())).await;
    let (probes, mut receiver) = tokio::sync::mpsc::channel(16);
    let checks = tokio::time::timeout_at(
        deadline,
        tcp::check_with_updates(&mut result.report, &cancel, Some(probes)),
    );
    let forward = async {
        while let Some(probe) = receiver.recv().await {
            if !publish(&updates, &cancel, Progress::Probe(probe)).await {
                break;
            }
        }
    };
    let (checks, ()) = tokio::join!(checks, forward);
    if checks.is_err() {
        mark_limit(
            &mut result.report,
            "Public discovery deadline reached during TCP checks",
        );
    }
    result.report.sources.sort_by_key(|source| source.id);
    result
}

async fn run_job(
    index: usize,
    mut job: Job,
    target: &input::Target,
    cancel: &CancellationToken,
    deadline: Instant,
    allowance: usize,
    authentication: Option<&Authentication>,
) -> (usize, Result) {
    let branch = async {
        if allowance == 0 {
            job.source.status = report::Status::Limited("HTTP request budget exhausted".into());
            return Result {
                report: report::Report {
                    sources: vec![job.source],
                    incomplete: vec!["HTTP request budget exhausted".into()],
                    ..Default::default()
                },
                ..Default::default()
            };
        }
        if cancel.is_cancelled() || Instant::now() >= deadline {
            job.source.status = if cancel.is_cancelled() {
                report::Status::Cancelled
            } else {
                report::Status::Limited("Public discovery deadline".into())
            };
            return Result {
                report: report::Report {
                    sources: vec![job.source],
                    ..Default::default()
                },
                ..Default::default()
            };
        }
        let mut fallback = job.source.clone();
        let branch = tokio::time::timeout_at(
            deadline,
            follow(
                job,
                target,
                cancel,
                allowance,
                None,
                authentication.map_or(&[], |auth| auth.sensitive.as_slice()),
                authentication,
            ),
        )
        .await;
        match branch {
            Ok(branch) => branch,
            Err(_) => {
                fallback.status =
                    report::Status::Limited("Public discovery deadline reached".into());
                Result {
                    report: report::Report {
                        sources: vec![fallback],
                        incomplete: vec!["Public discovery deadline reached".into()],
                        ..Default::default()
                    },
                    ..Default::default()
                }
            }
        }
    }
    .await;
    (index, branch)
}

pub(super) async fn retry(
    pending: Pending,
    username: String,
    password: String,
    cancel: CancellationToken,
    known: Vec<report::Probe>,
    authentication: Authentication,
) -> Result {
    let sensitive = vec![
        password.clone(),
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}")),
        encoded(&password),
    ];
    let mut source = source(
        pending.source + 1_000_000,
        &format!("{} — approved retry", pending.name()),
        pending.url().as_str(),
        kind_source(&pending.kind),
    );
    source.redirects = pending.redirects.clone();
    source.service = pending.kind.service();
    source
        .details
        .push("Authenticated attempt approved for this destination domain".into());
    let target = pending
        .mailbox
        .as_deref()
        .and_then(|mailbox| input::Target::parse(mailbox).ok())
        .or_else(|| {
            pending
                .url()
                .host_str()
                .and_then(|host| input::Target::parse(host).ok())
        });
    let Some(target) = target else {
        source.status = report::Status::Malformed("Missing discovery identity".into());
        return Result {
            report: report::Report {
                sources: vec![source],
                ..Default::default()
            },
            pending: Vec::new(),
        };
    };
    let request = pending.request.clone();
    let job = Job {
        source: source.clone(),
        request: Some(request.clone()),
        kind: pending.kind,
        mailbox: pending.mailbox,
    };
    let approval = match http::Approved::new(request, username, password) {
        Ok(approval) => approval,
        Err(error) => {
            source.status = report::Status::Failed(error.to_string());
            return Result {
                report: report::Report {
                    sources: vec![source],
                    ..Default::default()
                },
                pending: Vec::new(),
            };
        }
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut result = match tokio::time::timeout_at(
        deadline,
        follow(
            job,
            &target,
            &cancel,
            6,
            Some(approval),
            &sensitive,
            Some(&authentication),
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            source.status = report::Status::Limited("Approved request deadline reached".into());
            Result {
                report: report::Report {
                    sources: vec![source],
                    ..Default::default()
                },
                pending: Vec::new(),
            }
        }
    };
    result.report.sockets = known;
    if tokio::time::timeout_at(deadline, tcp::check(&mut result.report, &cancel))
        .await
        .is_err()
    {
        mark_limit(
            &mut result.report,
            "Approved request deadline reached during TCP checks",
        );
    }
    result
}

fn source(id: u64, name: &str, location: &str, kind: report::Kind) -> report::Source {
    report::Source {
        id,
        name: name.into(),
        location: location.into(),
        kind,
        service: None,
        status: report::Status::Checking,
        details: Vec::new(),
        redirects: Vec::new(),
    }
}

fn kind_source(kind: &Kind) -> report::Kind {
    match kind {
        Kind::Autoconfig => report::Kind::Autoconfig,
        Kind::Autodiscover { .. } | Kind::RedirectProbe => report::Kind::Autodiscover,
        Kind::Microsoft365 => report::Kind::Microsoft365,
        Kind::Dav(_) => report::Kind::Dav,
    }
}

fn push_job(
    jobs: &mut Vec<Job>,
    next: &mut u64,
    url: Url,
    kind: Kind,
    source_kind: report::Kind,
    mailbox: Option<&str>,
) {
    let mut source = source(*next, kind.label(), url.as_str(), source_kind);
    source.service = kind.service();
    *next += 1;
    if url.scheme() == "http" {
        source.details.push(
            "Insecure HTTP discovery evidence; credentials will never be sent over HTTP".into(),
        );
    }
    let request = match request(url, &kind, mailbox) {
        Ok(request) => Some(request),
        Err(status) => {
            source.status = status;
            None
        }
    };
    jobs.push(Job {
        source,
        request,
        kind,
        mailbox: mailbox.map(str::to_owned),
    });
}

fn request(
    url: Url,
    kind: &Kind,
    mailbox: Option<&str>,
) -> std::result::Result<http::Request, report::Status> {
    if matches!(kind, Kind::Microsoft365) && mailbox.is_none() {
        return Err(report::Status::NeedsEmail);
    }
    let (method, body) = if let Kind::Autodiscover { mobile } = kind {
        let mailbox = mailbox.ok_or(report::Status::NeedsEmail)?;
        (Method::POST, Some(autodiscover::request(mailbox, *mobile)))
    } else {
        (Method::GET, None)
    };
    http::Request::new(url, method, body)
        .map_err(|error| report::Status::Malformed(error.to_string()))
}

async fn follow(
    mut job: Job,
    target: &input::Target,
    cancel: &CancellationToken,
    allowance: usize,
    mut approval: Option<http::Approved>,
    sensitive: &[String],
    authentication: Option<&Authentication>,
) -> Result {
    let mut result = Result::default();
    let Some(mut request) = job.request.take() else {
        result.report.sources.push(job.source);
        return result;
    };
    let mut seen = BTreeSet::new();
    let mut redirected = false;
    for hop in 0..allowance.min(6) {
        if !seen.insert(format!(
            "{}|{}",
            request.url(),
            job.mailbox.as_deref().unwrap_or("")
        )) {
            job.source.status = report::Status::Failed("Discovery redirect loop".into());
            break;
        }
        if approval.is_none()
            && let Some(authentication) = authentication
        {
            match authentication.approve(&request) {
                Ok(approved) => approval = approved,
                Err(error) => {
                    job.source.status = report::Status::Failed(error.to_string());
                    break;
                }
            }
        }
        let authenticated = approval.is_some();
        let response = if let Some(approval) = approval.take() {
            http::execute_approved(approval, cancel).await
        } else {
            http::execute(&request, cancel).await
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                job.source.status = match error {
                    http::Error::Cancelled => report::Status::Cancelled,
                    http::Error::BodyLimit => report::Status::Limited(error.to_string()),
                    _ => report::Status::Failed(error.to_string()),
                };
                break;
            }
        };
        if sensitive
            .iter()
            .filter(|value| !value.is_empty())
            .any(|value| {
                response
                    .location
                    .as_ref()
                    .is_some_and(|location| location.contains(value))
            })
        {
            job.source.status =
                report::Status::Failed("Server echoed credentials; redirect discarded".into());
            break;
        }
        job.source.details.push(format!(
            "{} {} → HTTP {}",
            request.method(),
            request.url(),
            response.status
        ));
        if let Some(content_type) = &response.content_type {
            job.source.details.push(format!(
                "Content-Type: {}",
                content_type.chars().take(256).collect::<String>()
            ));
        }
        if response.status == 401 {
            job.source.status = match response.authentication {
                http::Challenge::Basic if request.url().scheme() != "https" => {
                    report::Status::UnsupportedAuth("Basic over plaintext HTTP is disabled".into())
                }
                http::Challenge::Basic if authenticated => report::Status::CredentialsRejected,
                http::Challenge::Basic => {
                    result.pending.push(Pending {
                        id: job.source.id * 16 + hop as u64,
                        source: job.source.id,
                        request: request.clone(),
                        kind: job.kind.clone(),
                        mailbox: job.mailbox.clone(),
                        redirects: job.source.redirects.clone(),
                    });
                    report::Status::NeedsPassword
                }
                http::Challenge::Unsupported => report::Status::UnsupportedAuth(
                    "Server requires OAuth, NTLM, Negotiate or another unsupported scheme".into(),
                ),
                http::Challenge::Missing | http::Challenge::None => {
                    report::Status::UnsupportedAuth("No usable WWW-Authenticate challenge".into())
                }
            };
            break;
        }
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let next = response
                .location
                .as_deref()
                .ok_or_else(|| "Redirect missing Location".to_owned())
                .and_then(|location| redirected_url(request.url(), location));
            match next {
                Ok(url) => {
                    job.source.redirects.push(report::Redirect {
                        from: request.url().to_string(),
                        to: url.to_string(),
                        reason: format!("HTTP {}", response.status),
                    });
                    if matches!(job.kind, Kind::RedirectProbe) {
                        if url.scheme() != "https" {
                            job.source.status = report::Status::Failed(
                                "Autodiscover redirect must lead to HTTPS".into(),
                            );
                            break;
                        }
                        job.kind = Kind::Autodiscover { mobile: false };
                    }
                    match self::request(url, &job.kind, job.mailbox.as_deref()) {
                        Ok(next) => request = next,
                        Err(status) => {
                            job.source.status = status;
                            break;
                        }
                    }
                    redirected = true;
                    job.source.status =
                        report::Status::Limited("Redirect/request budget reached".into());
                    continue;
                }
                Err(error) => {
                    job.source.status = report::Status::Failed(error);
                    break;
                }
            }
        }
        if response.status == 403 {
            job.source.status = report::Status::AccessDenied;
            break;
        }
        if matches!(response.status, 404 | 410) {
            job.source.status = report::Status::Absent;
            break;
        }
        if !(200..300).contains(&response.status) {
            job.source.status = report::Status::Failed(format!("HTTP {}", response.status));
            break;
        }
        if let Kind::Dav(service) = &job.kind {
            let mut candidate = report::Candidate::new(service.clone());
            candidate.endpoint = report::Endpoint::url(request.url().clone()).ok();
            candidate.declaration = report::Declaration::Metadata;
            candidate.notes.push(
                if redirected {
                    "DAV discovery redirect target; protocol support not verified"
                } else {
                    "Discovery URL responded; HTTP success does not prove DAV support"
                }
                .into(),
            );
            add_candidates(&mut result.report, job.source.id, vec![candidate]);
            job.source.status = report::Status::Found;
            break;
        }
        if matches!(job.kind, Kind::Microsoft365) {
            match microsoft365::parse(&response.body) {
                Ok(Some(candidate)) => {
                    add_candidates(&mut result.report, job.source.id, vec![candidate]);
                    job.source.status = report::Status::Found;
                }
                Ok(None) => job.source.status = report::Status::Absent,
                Err(error) => job.source.status = report::Status::Malformed(error.to_string()),
            }
            break;
        }
        let text = match response.text() {
            Ok(text) => text,
            Err(_) => {
                job.source.status =
                    report::Status::Malformed("Unsupported XML encoding (requires UTF-8)".into());
                break;
            }
        };
        match &job.kind {
            Kind::Autoconfig => match autoconfig::parse(text, target) {
                Ok(candidates) => {
                    job.source.status = if candidates.is_empty() {
                        report::Status::Absent
                    } else {
                        report::Status::Found
                    };
                    add_candidates(&mut result.report, job.source.id, candidates);
                }
                Err(error) => job.source.status = report::Status::Malformed(error.to_string()),
            },
            Kind::Autodiscover { .. } => match autodiscover::parse(text) {
                Ok(autodiscover::Response::Settings(candidates)) => {
                    job.source.status = report::Status::Found;
                    add_candidates(&mut result.report, job.source.id, candidates);
                }
                Ok(autodiscover::Response::RedirectUrl(location)) => {
                    if contains_secret(&location, sensitive) {
                        job.source.status = report::Status::Failed(
                            "Server echoed credentials; redirect discarded".into(),
                        );
                        break;
                    }
                    match redirected_url(request.url(), &location) {
                        Ok(url) => {
                            job.source.redirects.push(report::Redirect {
                                from: request.url().to_string(),
                                to: url.to_string(),
                                reason: "XML redirectUrl".into(),
                            });
                            match self::request(url, &job.kind, job.mailbox.as_deref()) {
                                Ok(next) => request = next,
                                Err(status) => {
                                    job.source.status = status;
                                    break;
                                }
                            }
                            job.source.status =
                                report::Status::Limited("Redirect/request budget reached".into());
                            continue;
                        }
                        Err(error) => job.source.status = report::Status::Failed(error),
                    }
                }
                Ok(autodiscover::Response::RedirectAddress(mailbox)) => {
                    if contains_secret(&mailbox, sensitive) {
                        job.source.status = report::Status::Failed(
                            "Server echoed credentials; redirect discarded".into(),
                        );
                        break;
                    }
                    match input::Target::parse(&mailbox) {
                        Ok(target) if target.mailbox().is_some() => {
                            let next = Url::parse(&format!(
                                "https://autodiscover.{}/autodiscover/autodiscover.xml",
                                target.domain()
                            ));
                            if let Ok(url) = next {
                                job.source.redirects.push(report::Redirect {
                                    from: job.mailbox.clone().unwrap_or_default(),
                                    to: mailbox.clone(),
                                    reason: "XML redirectAddr (login username unchanged)".into(),
                                });
                                job.mailbox = Some(mailbox);
                                match self::request(url, &job.kind, job.mailbox.as_deref()) {
                                    Ok(next) => request = next,
                                    Err(status) => {
                                        job.source.status = status;
                                        break;
                                    }
                                }
                                job.source.status = report::Status::Limited(
                                    "Redirect/request budget reached".into(),
                                );
                                continue;
                            }
                        }
                        _ => {}
                    }
                    job.source.status =
                        report::Status::Malformed("Invalid redirect email address".into());
                }
                Ok(autodiscover::Response::ServiceError { code, message }) => {
                    job.source.status =
                        report::Status::Failed(format!("Autodiscover error {code}: {message}"));
                }
                Err(error) => job.source.status = report::Status::Malformed(error.to_string()),
            },
            Kind::RedirectProbe => {
                job.source.status = report::Status::Absent;
                job.source
                    .details
                    .push("HTTP endpoint did not return an Autodiscover redirect".into());
            }
            Kind::Dav(_) | Kind::Microsoft365 => {}
        }
        break;
    }
    result.report.sources.push(job.source);
    redact(&mut result.report, sensitive);
    result
}

fn contains_secret(value: &str, sensitive: &[String]) -> bool {
    sensitive
        .iter()
        .filter(|secret| !secret.is_empty())
        .any(|secret| value.contains(secret))
}

fn redact(report: &mut report::Report, sensitive: &[String]) {
    let clean = |value: &mut String| {
        for secret in sensitive.iter().filter(|secret| !secret.is_empty()) {
            *value = value.replace(secret, "[redacted]");
        }
    };
    for source in &mut report.sources {
        clean(&mut source.name);
        clean(&mut source.location);
        for detail in &mut source.details {
            clean(detail);
        }
        match &mut source.status {
            report::Status::Failed(value)
            | report::Status::Malformed(value)
            | report::Status::Limited(value)
            | report::Status::UnsupportedAuth(value) => clean(value),
            _ => {}
        }
        for redirect in &mut source.redirects {
            clean(&mut redirect.from);
            clean(&mut redirect.to);
            clean(&mut redirect.reason);
        }
    }
    for candidate in &mut report.candidates {
        if candidate
            .endpoint
            .as_ref()
            .is_some_and(|endpoint| contains_secret(&endpoint.to_string(), sensitive))
        {
            candidate.endpoint = None;
            candidate
                .notes
                .push("Credential-echoing endpoint discarded".into());
        }
        if let report::Service::Other(value) = &mut candidate.service {
            clean(value);
        }
        for value in candidate
            .socket_types
            .iter_mut()
            .chain(candidate.authentication.iter_mut())
            .chain(candidate.notes.iter_mut())
        {
            clean(value);
        }
        if let Some(value) = &mut candidate.username {
            clean(value);
        }
    }
}

fn redirected_url(from: &Url, location: &str) -> std::result::Result<Url, String> {
    let url = from
        .join(location)
        .map_err(|_| "Malformed redirect URL".to_owned())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("Unsupported redirect URL".into());
    }
    if from.scheme() == "https" && url.scheme() != "https" {
        return Err("HTTPS downgrade rejected".into());
    }
    Ok(url)
}

fn add_candidates(report: &mut report::Report, source: u64, candidates: Vec<report::Candidate>) {
    for mut candidate in candidates {
        if report.candidates.len() >= 256 {
            mark_limit(
                report,
                "Configuration limit reached (256); additional declarations omitted",
            );
            break;
        }
        candidate.source = source;
        candidate.id = source * 512
            + report
                .candidates
                .iter()
                .filter(|candidate| candidate.source == source)
                .count() as u64;
        report.candidates.push(candidate);
    }
}

fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn mark_limit(report: &mut report::Report, reason: &str) {
    if !report.incomplete.iter().any(|existing| existing == reason) {
        report.incomplete.push(reason.into());
    }
}

fn merge(result: &mut Result, branch: Result) {
    for source in branch.report.sources {
        result.report.sources.push(source);
    }
    for candidate in branch.report.candidates {
        let source = candidate.source;
        add_candidates(&mut result.report, source, vec![candidate]);
    }
    result.report.incomplete.extend(branch.report.incomplete);
    result.pending.extend(branch.pending);
}

fn guesses(target: &input::Target, next: &mut u64, report: &mut report::Report) {
    for (service, names, ports) in [
        (report::Service::Imap, &["imap", "mail"][..], [143, 993]),
        (
            report::Service::Pop3,
            &["pop", "pop3", "mail"][..],
            [110, 995],
        ),
        (report::Service::Smtp, &["smtp", "mail"][..], [587, 465]),
    ] {
        for name in names {
            for port in ports {
                let host = format!("{name}.{}", target.domain());
                let mut source = source(
                    *next,
                    "Common hostname guess",
                    &format!("{host}:{port}"),
                    report::Kind::Guess,
                );
                *next += 1;
                source.status = report::Status::Found;
                source.service = Some(service.clone());
                source.details.push("Guess only; not a published configuration. TCP does not verify the advertised protocol.".into());
                let mut candidate = report::Candidate::new(service.clone());
                candidate.endpoint = report::Endpoint::host(&host, port).ok();
                candidate.declaration = report::Declaration::Guess;
                candidate.socket_types.push(
                    if matches!(port, 993 | 995 | 465) {
                        "Implicit TLS (guessed)"
                    } else {
                        "STARTTLS (guessed)"
                    }
                    .into(),
                );
                add_candidates(report, source.id, vec![candidate]);
                report.sources.push(source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn microsoft_365_json_flows_through_discovery_without_sending_unapproved_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::install_tls_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "http://{}/autodiscover.json",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let mut bytes = [0; 1024];
                let size = socket.read(&mut bytes).await.unwrap();
                assert!(size > 0 && request.len() + size < 8192);
                request.extend_from_slice(&bytes[..size]);
            }
            let body = r#"{"Protocol":"Ews","Url":"https://outlook.office365.com/EWS/Exchange.asmx","ServerLocation":"ExchangeOnline"}"#;
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        let mut jobs = Vec::new();
        let mut next = 1;
        push_job(
            &mut jobs,
            &mut next,
            url,
            Kind::Microsoft365,
            report::Kind::Microsoft365,
            Some("alice@example.com"),
        );
        let auth = Authentication::new(
            "alice@example.com".into(),
            "test-password".into(),
            vec!["example.com".into()],
        );
        let result = follow(
            jobs.pop().unwrap(),
            &input::Target::parse("alice@example.com").unwrap(),
            &CancellationToken::new(),
            6,
            None,
            &auth.sensitive,
            Some(&auth),
        )
        .await;
        assert_eq!(result.report.sources[0].status, report::Status::Found);
        assert_eq!(result.report.sources[0].service, Some(report::Service::Ews));
        assert_eq!(
            result.report.candidates[0]
                .endpoint
                .as_ref()
                .unwrap()
                .hostname(),
            "outlook.office365.com"
        );
        assert!(result.pending.is_empty());
        let wire_request = server.await.unwrap();
        assert!(wire_request.starts_with("GET /autodiscover.json "));
        assert!(!wire_request.to_ascii_lowercase().contains("authorization:"));
        assert!(!wire_request.contains("test-password"));
        assert!(matches!(
            request(microsoft365::url(None), &Kind::Microsoft365, None),
            Err(report::Status::NeedsEmail)
        ));
    }

    #[test]
    fn initial_dns_sources_keep_service_ownership_without_records() {
        let target = input::Target::parse("example.test").unwrap();
        let report = initial_report(&target);
        assert_eq!(report.sources.len(), 15);
        for source in report.sources {
            let expected = if source.location.starts_with("_submission") {
                Some(report::Service::Smtp)
            } else if source.location.starts_with("_imap") {
                Some(report::Service::Imap)
            } else if source.location.starts_with("_pop3") {
                Some(report::Service::Pop3)
            } else if source.location.starts_with("_caldav") {
                Some(report::Service::CalDav)
            } else if source.location.starts_with("_carddav") {
                Some(report::Service::CardDav)
            } else {
                None
            };
            assert_eq!(source.service, expected, "{}", source.location);
            assert_eq!(source.status, report::Status::Checking);
        }
    }

    #[test]
    fn http_source_ownership_is_derived_from_discovery_kind() {
        let mut jobs = Vec::new();
        let mut next = 1;
        for (kind, expected) in [
            (
                Kind::Dav(report::Service::CalDav),
                Some(report::Service::CalDav),
            ),
            (
                Kind::Dav(report::Service::CardDav),
                Some(report::Service::CardDav),
            ),
            (
                Kind::Autodiscover { mobile: true },
                Some(report::Service::ActiveSync),
            ),
            (Kind::Autodiscover { mobile: false }, None),
            (Kind::RedirectProbe, None),
            (Kind::Autoconfig, None),
        ] {
            let source_kind = kind_source(&kind);
            push_job(
                &mut jobs,
                &mut next,
                Url::parse("https://redirected.test/custom").unwrap(),
                kind,
                source_kind,
                Some("alice@example.test"),
            );
            assert_eq!(jobs.last().unwrap().source.service, expected);
        }
        let mut report = report::Report::default();
        guesses(
            &input::Target::parse("example.test").unwrap(),
            &mut next,
            &mut report,
        );
        for candidate in &report.candidates {
            assert_eq!(
                report
                    .sources
                    .iter()
                    .find(|source| source.id == candidate.source)
                    .unwrap()
                    .service
                    .as_ref(),
                Some(&candidate.service)
            );
        }
    }

    #[tokio::test]
    async fn approved_retry_retains_protocol_scope_on_failed_credentials() {
        for (kind, expected) in [
            (
                Kind::Dav(report::Service::CardDav),
                Some(report::Service::CardDav),
            ),
            (
                Kind::Autodiscover { mobile: true },
                Some(report::Service::ActiveSync),
            ),
            (Kind::Autodiscover { mobile: false }, None),
        ] {
            let pending = Pending {
                id: 1,
                source: 1,
                request: http::Request::new(
                    Url::parse("https://redirected.test/custom").unwrap(),
                    Method::GET,
                    None,
                )
                .unwrap(),
                kind,
                mailbox: Some("alice@example.test".into()),
                redirects: Vec::new(),
            };
            let result = retry(
                pending,
                "invalid:name".into(),
                "test-password".into(),
                CancellationToken::new(),
                Vec::new(),
                Authentication::new("invalid:name".into(), "test-password".into(), Vec::new()),
            )
            .await;
            assert_eq!(result.report.sources.len(), 1);
            assert_eq!(result.report.sources[0].service, expected);
            assert!(matches!(
                result.report.sources[0].status,
                report::Status::Failed(_)
            ));
        }
    }

    #[test]
    fn domain_approval_authenticates_initial_requests_and_rechecks_each_destination() {
        let auth = Authentication::new(
            "alice@example.com".into(),
            "test-password".into(),
            vec!["example.com".into()],
        );
        for destination in [
            "https://example.com/autodiscover/autodiscover.xml",
            "https://autoconfig.example.com/mail/config-v1.1.xml",
            "https://DAV.EXAMPLE.COM:8443/calendar",
            "https://example.com./dav",
        ] {
            let request =
                http::Request::new(Url::parse(destination).unwrap(), Method::GET, None).unwrap();
            assert!(auth.approve(&request).unwrap().is_some(), "{destination}");
        }
        for destination in [
            "http://autoconfig.example.com/config.xml",
            "https://example.com.evil.test/dav",
            "https://notexample.com/dav",
            "https://other.test/dav",
        ] {
            let request =
                http::Request::new(Url::parse(destination).unwrap(), Method::GET, None).unwrap();
            assert!(auth.approve(&request).unwrap().is_none(), "{destination}");
        }
        let request = http::Request::new(
            Url::parse("https://example.com/dav").unwrap(),
            Method::GET,
            None,
        )
        .unwrap();
        let missing_password = Authentication::new(
            "alice@example.com".into(),
            String::new(),
            vec!["example.com".into()],
        );
        assert!(missing_password.approve(&request).unwrap().is_none());
        let missing_username =
            Authentication::new(String::new(), "password".into(), vec!["example.com".into()]);
        assert!(missing_username.approve(&request).unwrap().is_none());
    }

    #[tokio::test]
    async fn autoconfig_http_waits_for_matching_https_outcome_and_never_runs_on_success() {
        crate::install_tls_provider();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for outcome in [
            report::Status::Found,
            report::Status::Failed("TLS transport failed".into()),
            report::Status::Malformed("Invalid XML".into()),
            report::Status::Absent,
            report::Status::NeedsPassword,
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!(
                "http://{}/mail/config-v1.1.xml?emailaddress=Alice%40example.test",
                listener.local_addr().unwrap()
            ))
            .unwrap();
            let mut primary_url = url.clone();
            primary_url.set_scheme("https").unwrap();
            let mut jobs = Vec::new();
            let mut next = 1;
            for url in [primary_url.clone(), url] {
                push_job(
                    &mut jobs,
                    &mut next,
                    url,
                    Kind::Autoconfig,
                    report::Kind::Autoconfig,
                    None,
                );
            }
            let mut queue = Queue::new(jobs);
            assert_eq!(
                queue.sources[1].status,
                report::Status::Absent,
                "deferred HTTP has no checking row"
            );
            let (primary, _) = queue.next().unwrap();
            assert_eq!(primary, 0);
            assert!(
                queue.next().is_none(),
                "HTTP cannot occupy a slot waiting for HTTPS"
            );
            let (release, released) = tokio::sync::oneshot::channel();
            let worker = tokio::spawn(async move {
                let status = released.await.unwrap();
                let mut primary =
                    source(1, "HTTPS", primary_url.as_str(), report::Kind::Autoconfig);
                primary.status = status;
                queue.complete(
                    0,
                    &Result {
                        report: report::Report {
                            sources: vec![primary],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    true,
                );
                if let Some((index, job)) = queue.next() {
                    assert_eq!(queue.sources[index].status, report::Status::Checking);
                    let (_, result) = run_job(
                        index,
                        job,
                        &input::Target::parse("example.test").unwrap(),
                        &CancellationToken::new(),
                        Instant::now() + Duration::from_secs(3),
                        6,
                        None,
                    )
                    .await;
                    result
                } else {
                    Result::default()
                }
            });
            assert!(
                tokio::time::timeout(Duration::from_millis(40), listener.accept())
                    .await
                    .is_err(),
                "no HTTP request before HTTPS completion"
            );
            let success = outcome == report::Status::Found;
            release.send(outcome).unwrap();
            if success {
                let result = tokio::time::timeout(Duration::from_secs(1), worker)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    result.report.sources.is_empty(),
                    "successful HTTPS suppresses the fallback row"
                );
                assert!(
                    tokio::time::timeout(Duration::from_millis(40), listener.accept())
                        .await
                        .is_err(),
                    "successful HTTPS must never contact HTTP"
                );
            } else {
                let (mut socket, _) =
                    tokio::time::timeout(Duration::from_secs(1), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut bytes = vec![0; 8192];
                let mut size = 0;
                while !bytes[..size].windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = socket.read(&mut bytes[size..]).await.unwrap();
                    assert!(read > 0);
                    size += read;
                }
                let request = std::str::from_utf8(&bytes[..size]).unwrap();
                assert!(
                    request.starts_with(
                        "GET /mail/config-v1.1.xml?emailaddress=Alice%40example.test "
                    )
                );
                assert!(!request.to_ascii_lowercase().contains("authorization:"));
                let body = "<clientConfig><emailProvider><incomingServer type='imap'><hostname>imap.example.test</hostname><port>993</port></incomingServer></emailProvider></clientConfig>";
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                let result = tokio::time::timeout(Duration::from_secs(1), worker)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(result.report.sources[0].status, report::Status::Found);
                assert_eq!(result.report.candidates.len(), 1);
            }
        }
    }

    #[test]
    fn autodiscover_http_waits_for_both_https_schemas_and_is_suppressed_by_either_success() {
        for order in [[0, 1], [1, 0]] {
            for outcomes in [
                [report::Status::Found, report::Status::Absent],
                [report::Status::Absent, report::Status::Found],
                [report::Status::Found, report::Status::Found],
                [
                    report::Status::Failed("TLS failed".into()),
                    report::Status::Absent,
                ],
                [
                    report::Status::Malformed("Bad XML".into()),
                    report::Status::NeedsPassword,
                ],
            ] {
                for allow_fallback in [true, false] {
                    let mut jobs = Vec::new();
                    let mut next = 1;
                    for kind in [
                        Kind::Autodiscover { mobile: false },
                        Kind::Autodiscover { mobile: true },
                        Kind::RedirectProbe,
                    ] {
                        let scheme = if matches!(kind, Kind::RedirectProbe) {
                            "http"
                        } else {
                            "https"
                        };
                        push_job(
                            &mut jobs,
                            &mut next,
                            Url::parse(&format!(
                                "{scheme}://autodiscover.example.test/autodiscover/autodiscover.xml"
                            ))
                            .unwrap(),
                            kind,
                            report::Kind::Autodiscover,
                            Some("alice@example.test"),
                        );
                    }
                    let mut queue = Queue::new(jobs);
                    assert_eq!(queue.next().unwrap().0, 0);
                    assert_eq!(queue.next().unwrap().0, 1);
                    assert!(
                        queue.next().is_none(),
                        "HTTP must not occupy a slot before HTTPS completes"
                    );
                    assert_eq!(queue.sources[2].status, report::Status::Absent);
                    for (step, index) in order.into_iter().enumerate() {
                        let mut source = source(
                            index as u64 + 1,
                            "HTTPS",
                            "https://autodiscover.example.test/autodiscover/autodiscover.xml",
                            report::Kind::Autodiscover,
                        );
                        source.status = outcomes[index].clone();
                        queue.complete(
                            index,
                            &Result {
                                report: report::Report {
                                    sources: vec![source],
                                    ..Default::default()
                                },
                                ..Default::default()
                            },
                            allow_fallback,
                        );
                        if step == 0 {
                            assert!(
                                queue.next().is_none(),
                                "a fast failure must wait for the other HTTPS schema"
                            );
                        }
                    }
                    let found = outcomes.contains(&report::Status::Found);
                    if !found && allow_fallback {
                        assert_eq!(queue.next().unwrap().0, 2);
                        assert_eq!(queue.sources[2].status, report::Status::Checking);
                    } else {
                        assert!(
                            queue.next().is_none(),
                            "HTTPS success or cancellation must suppress HTTP"
                        );
                        assert!(queue.waiting[2].is_none());
                    }
                    assert!(queue.next().is_none(), "the fallback may run only once");
                }
            }
        }
    }

    #[test]
    fn autodiscover_fallback_matches_its_exact_https_url_and_not_another_host() {
        let mut jobs = Vec::new();
        let mut next = 1;
        for (url, kind) in [
            (
                "https://autodiscover.example.test/autodiscover/autodiscover.xml",
                Kind::Autodiscover { mobile: false },
            ),
            (
                "https://srv.example.test/autodiscover/autodiscover.xml",
                Kind::Autodiscover { mobile: false },
            ),
            (
                "http://autodiscover.example.test/autodiscover/autodiscover.xml",
                Kind::RedirectProbe,
            ),
        ] {
            push_job(
                &mut jobs,
                &mut next,
                Url::parse(url).unwrap(),
                kind,
                report::Kind::Autodiscover,
                Some("alice@example.test"),
            );
        }
        let mut queue = Queue::new(jobs);
        assert_eq!(queue.next().unwrap().0, 0);
        assert_eq!(queue.next().unwrap().0, 1);
        let mut source = source(
            2,
            "SRV HTTPS",
            "https://srv.example.test/autodiscover/autodiscover.xml",
            report::Kind::Autodiscover,
        );
        source.status = report::Status::Found;
        queue.complete(
            1,
            &Result {
                report: report::Report {
                    sources: vec![source.clone()],
                    ..Default::default()
                },
                ..Default::default()
            },
            true,
        );
        assert!(
            queue.next().is_none(),
            "an unrelated endpoint must not release HTTP"
        );
        source.status = report::Status::Absent;
        queue.complete(
            0,
            &Result {
                report: report::Report {
                    sources: vec![source],
                    ..Default::default()
                },
                ..Default::default()
            },
            true,
        );
        assert_eq!(
            queue.next().unwrap().0,
            2,
            "success on another host must not suppress the fallback"
        );
    }

    #[test]
    fn autoconfig_tries_default_then_well_known_https_before_http_and_stops_on_success() {
        let urls = [
            "https://autoconfig.example.test/mail/config-v1.1.xml?emailaddress=alice",
            "http://autoconfig.example.test/mail/config-v1.1.xml?emailaddress=alice",
            "https://example.test/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice",
            "http://example.test/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice",
        ];
        for first_success in [Some(0), Some(1), Some(2), Some(3), None] {
            for allow_fallback in [true, false] {
                let mut jobs = Vec::new();
                let mut next = 1;
                for url in urls {
                    push_job(
                        &mut jobs,
                        &mut next,
                        Url::parse(url).unwrap(),
                        Kind::Autoconfig,
                        report::Kind::Autoconfig,
                        None,
                    );
                }
                let mut queue = Queue::new(jobs);
                assert!(
                    queue
                        .sources
                        .iter()
                        .skip(1)
                        .all(|source| source.status == report::Status::Absent)
                );
                for (step, index) in [0, 2, 1, 3].into_iter().enumerate() {
                    let (actual, mut job) = queue.next().expect("next preferred location");
                    assert_eq!(actual, index);
                    assert_eq!(job.request.as_ref().unwrap().url().as_str(), urls[index]);
                    assert_eq!(queue.sources[index].status, report::Status::Checking);
                    assert!(
                        queue.next().is_none(),
                        "later locations must wait for this result"
                    );
                    let success = first_success == Some(step);
                    job.source.status = if success {
                        report::Status::Found
                    } else {
                        [
                            report::Status::Absent,
                            report::Status::Malformed("Bad XML".into()),
                            report::Status::NeedsPassword,
                            report::Status::Failed("Transport failed".into()),
                        ][step]
                            .clone()
                    };
                    queue.complete(
                        index,
                        &Result {
                            report: report::Report {
                                sources: vec![job.source],
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        allow_fallback,
                    );
                    if success || !allow_fallback {
                        break;
                    }
                }
                assert!(queue.next().is_none());
                assert!(
                    queue.waiting.iter().all(Option::is_none),
                    "success or cancellation discards all later locations"
                );
            }
        }
    }

    #[tokio::test]
    async fn dns_checks_queue_together_and_fast_reply_is_published_before_slow_reply() {
        use hickory_client::proto::op::{Message, MessageType};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let (all_started, started) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let responder = tokio::spawn(async move {
            let mut requests = Vec::new();
            let mut bytes = [0; 4096];
            // Four queries may be in flight while the remaining checks queue.
            while requests.len() < 4 {
                let (size, peer) = socket.recv_from(&mut bytes).await.unwrap();
                requests.push((Message::from_vec(&bytes[..size]).unwrap(), peer));
            }
            all_started.send(()).unwrap();
            let fast = requests
                .iter()
                .position(|(message, _)| {
                    message.queries()[0]
                        .name()
                        .to_utf8()
                        .starts_with("_imaps._tcp.")
                })
                .unwrap();
            let (mut message, peer) = requests.remove(fast);
            message.set_message_type(MessageType::Response);
            socket
                .send_to(&message.to_vec().unwrap(), peer)
                .await
                .unwrap();
            released.await.unwrap();
            for (mut message, peer) in requests {
                message.set_message_type(MessageType::Response);
                socket
                    .send_to(&message.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
            for _ in 4..15 {
                let (size, peer) = socket.recv_from(&mut bytes).await.unwrap();
                let mut message = Message::from_vec(&bytes[..size]).unwrap();
                message.set_message_type(MessageType::Response);
                socket
                    .send_to(&message.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let target = input::Target::parse("example.test").unwrap();
        let cancel = CancellationToken::new();
        let (updates, mut receiver) = tokio::sync::mpsc::channel(32);
        let worker =
            tokio::spawn(async move { dns_phase(&target, Ok(server), &cancel, &updates).await });
        tokio::time::timeout(Duration::from_secs(2), started)
            .await
            .unwrap()
            .unwrap();
        let update = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        let Progress::Snapshot(result) = update else {
            panic!("expected a DNS snapshot")
        };
        assert_eq!(result.report.sources.len(), 15);
        assert_eq!(
            result
                .report
                .sources
                .iter()
                .filter(|source| source.status == report::Status::Checking)
                .count(),
            14
        );
        let fast = result
            .report
            .sources
            .iter()
            .find(|source| source.location.starts_with("_imaps._tcp."))
            .unwrap();
        assert_eq!(fast.status, report::Status::Absent);
        let slow = result
            .report
            .sources
            .iter()
            .find(|source| source.location.starts_with("_submission._tcp."))
            .unwrap();
        assert_eq!(slow.status, report::Status::Checking);
        assert!(
            !worker.is_finished(),
            "the slow records must still be pending"
        );
        release.send(()).unwrap();
        let answers = tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert!(answers.iter().all(Option::is_some));
        responder.await.unwrap();
    }

    #[test]
    fn redirects_cannot_downgrade_or_embed_credentials() {
        let from =
            Url::parse("https://autodiscover.example.test/autodiscover/autodiscover.xml").unwrap();
        for location in [
            "http://example.test/",
            "https://user:pass@example.test/",
            "file:///x",
        ] {
            assert!(redirected_url(&from, location).is_err());
        }
        assert_eq!(
            redirected_url(&from, "/new").unwrap().as_str(),
            "https://autodiscover.example.test/new"
        );
    }

    #[test]
    fn domain_only_keeps_personalized_skip_visible() {
        let mut jobs = Vec::new();
        push_job(
            &mut jobs,
            &mut 1,
            Url::parse("https://example.test/autodiscover/autodiscover.xml").unwrap(),
            Kind::Autodiscover { mobile: false },
            report::Kind::Autodiscover,
            None,
        );
        assert!(jobs[0].request.is_none());
        assert_eq!(jobs[0].source.status, report::Status::NeedsEmail);
    }

    #[test]
    fn merging_preserves_every_declaration_with_distinct_ids() {
        let mut result = Result::default();
        let mut branch = Result::default();
        let candidates = vec![
            report::Candidate::new(report::Service::Imap),
            report::Candidate::new(report::Service::Imap),
        ];
        add_candidates(&mut branch.report, 9, candidates);
        merge(&mut result, branch);
        assert_eq!(result.report.candidates.len(), 2);
        assert_ne!(
            result.report.candidates[0].id,
            result.report.candidates[1].id
        );
        assert!(
            result
                .report
                .candidates
                .iter()
                .all(|candidate| candidate.source == 9)
        );
    }

    #[test]
    fn credential_echoes_never_reach_report() {
        let mut report = report::Report::default();
        let mut candidate = report::Candidate::new(report::Service::Imap);
        candidate.username = Some("secret-password".into());
        candidate
            .notes
            .push("A server echoed secret-password".into());
        report.candidates.push(candidate);
        redact(&mut report, &["secret-password".into()]);
        assert!(!format!("{report:?}").contains("secret-password"));
    }

    #[tokio::test]
    async fn http_redirect_loop_retains_source_and_history() {
        crate::install_tls_provider();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/config", listener.local_addr().unwrap())).unwrap();
        let responder = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            assert!(socket.read(&mut buffer).await.unwrap() > 0);
            socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: /config\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        });
        let job = Job {
            source: source(1, "Autoconfig", url.as_str(), report::Kind::Autoconfig),
            request: Some(http::Request::new(url, Method::GET, None).unwrap()),
            kind: Kind::Autoconfig,
            mailbox: None,
        };
        let result = follow(
            job,
            &input::Target::parse("example.test").unwrap(),
            &CancellationToken::new(),
            6,
            None,
            &[],
            None,
        )
        .await;
        assert_eq!(result.report.sources.len(), 1);
        assert_eq!(result.report.sources[0].redirects.len(), 1);
        assert!(
            matches!(&result.report.sources[0].status, report::Status::Failed(reason) if reason.contains("loop"))
        );
        responder.await.unwrap();
    }

    #[test]
    fn guesses_cannot_displace_published_configurations_at_limit() {
        let mut report = report::Report::default();
        add_candidates(
            &mut report,
            1,
            (0..256)
                .map(|_| report::Candidate::new(report::Service::Imap))
                .collect(),
        );
        guesses(
            &input::Target::parse("example.test").unwrap(),
            &mut 2,
            &mut report,
        );
        assert_eq!(report.candidates.len(), 256);
        assert!(
            report
                .candidates
                .iter()
                .all(|candidate| candidate.declaration == report::Declaration::Published)
        );
        assert!(!report.incomplete.is_empty());
    }

    #[tokio::test]
    async fn post_redirect_replays_body_and_plaintext_challenge_stays_unsupported() {
        crate::install_tls_provider();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "http://{}/autodiscover.xml",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let responder = tokio::spawn(async move {
            for hop in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = vec![0; 8192];
                let mut received = 0;
                loop {
                    let count = socket.read(&mut bytes[received..]).await.unwrap();
                    assert!(count > 0);
                    received += count;
                    let text = std::str::from_utf8(&bytes[..received]).unwrap();
                    if text.contains("</Autodiscover>") {
                        break;
                    }
                }
                let request = std::str::from_utf8(&bytes[..received]).unwrap();
                assert!(request.starts_with(if hop == 0 {
                    "POST /autodiscover.xml "
                } else {
                    "POST /next "
                }));
                assert!(request.contains("Alice@example.test"));
                assert!(!request.to_ascii_lowercase().contains("authorization:"));
                let response = if hop == 0 {
                    "HTTP/1.1 303 See Other\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"discovery\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let target = input::Target::parse("Alice@example.test").unwrap();
        let kind = Kind::Autodiscover { mobile: false };
        let job = Job {
            source: source(1, kind.label(), url.as_str(), report::Kind::Autodiscover),
            request: Some(request(url, &kind, target.mailbox()).unwrap()),
            kind,
            mailbox: target.mailbox().map(str::to_owned),
        };
        let result = follow(job, &target, &CancellationToken::new(), 6, None, &[], None).await;
        assert_eq!(result.report.sources[0].redirects.len(), 1);
        assert!(matches!(
            result.report.sources[0].status,
            report::Status::UnsupportedAuth(_)
        ));
        assert!(
            result.pending.is_empty(),
            "Plaintext endpoints must never offer sending a password"
        );
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn password_substring_in_authentication_name_does_not_discard_configuration() {
        crate::install_tls_provider();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/config", listener.local_addr().unwrap())).unwrap();
        let responder = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            assert!(socket.read(&mut buffer).await.unwrap() > 0);
            let body = r#"<clientConfig><emailProvider><incomingServer type="imap"><hostname>imap.example.test</hostname><port>993</port><authentication>password-cleartext</authentication><password>password</password></incomingServer></emailProvider></clientConfig>"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let job = Job {
            source: source(1, "Autoconfig", url.as_str(), report::Kind::Autoconfig),
            request: Some(http::Request::new(url, Method::GET, None).unwrap()),
            kind: Kind::Autoconfig,
            mailbox: None,
        };
        let result = follow(
            job,
            &input::Target::parse("example.test").unwrap(),
            &CancellationToken::new(),
            6,
            None,
            &["password".into()],
            None,
        )
        .await;
        assert_eq!(result.report.sources[0].status, report::Status::Found);
        assert_eq!(result.report.candidates.len(), 1);
        assert_eq!(
            result.report.candidates[0]
                .endpoint
                .as_ref()
                .unwrap()
                .hostname(),
            "imap.example.test"
        );
        assert!(!format!("{:?}", result.report).contains("password"));
        responder.await.unwrap();
    }
}
