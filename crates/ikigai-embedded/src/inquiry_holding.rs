//! Config-home mount and host-owned timer for the contact inquiry holding stage.
//!
//! The inquiry crate's shadow policy still takes and sends tuples. Here shadow is a
//! read-only pass using the same judgment function, not that policy.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use ikigai_core::{
    ArgRef, ArgSpec, Capability, Description, Endpoint, EndpointSpace, Error, Exact, Invocation,
    Iri, Kernel, ReprType, Representation, Request, Space, SystemClock, Verb,
};
use ikigai_inquiry::{
    date, example,
    funnel::{self, Reason, Verdict},
    holding_space, layer, Policy, HOLDING_STAGE,
};
use ikigai_time::{JobRegistry, Schedule};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{Map, Value};

use crate::{MountKind, MountSpec};

const FILE: &str = "inquiry-holding.json";
const SPACE: &str = "urn:ikigai:space:inquiry-holding";
const JOB: &str = "urn:ikigai:job:inquiry-holding";

struct Config {
    policy: Policy,
    layer_door: String,
    mode: Mode,
    min_age: u64,
    job: Option<Job>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Shadow,
    Live,
}

struct Job {
    instance: String,
    schedule: Schedule,
    capability: Capability,
}

fn setting<T: DeserializeOwned>(
    settings: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<T>, String> {
    settings
        .remove(key)
        .map(|v| serde_json::from_value(v).map_err(|e| format!("invalid `{key}`: {e}")))
        .transpose()
}

fn required<T: DeserializeOwned>(
    settings: &mut Map<String, Value>,
    key: &str,
) -> Result<T, String> {
    setting(settings, key)?.ok_or_else(|| format!("missing `{key}`"))
}

fn unknown(settings: &Map<String, Value>) -> Result<(), String> {
    if let Some(key) = settings.keys().next() {
        return Err(format!("unknown key `{key}`"));
    }
    Ok(())
}

fn parse(text: &str) -> Result<Config, String> {
    let mut settings =
        serde_json::from_str(text).map_err(|e| format!("cannot read the settings: {e}"))?;
    let owner: String = required(&mut settings, "owner")?;
    let mut policy = Policy::for_owner(&owner).map_err(|e| format!("invalid `owner`: {e}"))?;
    let layer_door: String = required(&mut settings, "layer_door")?;
    let valid_door = if let Some(peer) = layer_door.strip_prefix("peer:") {
        crate::config::peer_cert_dir_in(Path::new("."), peer).is_some()
    } else if let Some(address) = layer_door.strip_prefix("quic://") {
        address.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty()
                && !host
                    .chars()
                    .any(|c: char| c.is_whitespace() || "/?#@".contains(c))
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        })
    } else {
        Path::new(&layer_door).is_absolute()
    };
    if !valid_door || layer_door.chars().any(char::is_control) {
        return Err("`layer_door` must name a peer:, quic://, or absolute socket target".into());
    }
    if let Some(model) = setting::<String>(&mut settings, "embed_model")? {
        if !name(&model, b"._:/-") {
            return Err("`embed_model` must be an Ollama model name".into());
        }
        policy.embed_model = model;
    }
    policy.classifier = required(&mut settings, "classifier")?;
    if !name(&policy.classifier, b"._-") {
        return Err("`classifier` must be a backend name, not an IRI".into());
    }
    let mode = setting(&mut settings, "mode")?.unwrap_or_default();
    let min_age = setting(&mut settings, "min_age")?.unwrap_or_default();
    let job = setting(&mut settings, "job")?
        .map(|row| parse_job(row, &policy, mode).map_err(|e| format!("`job`: {e}")))
        .transpose()?;
    unknown(&settings)?;
    Ok(Config {
        policy,
        layer_door,
        mode,
        min_age,
        job,
    })
}

fn name(value: &str, extra: &[u8]) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn parse_job(mut row: Map<String, Value>, policy: &Policy, mode: Mode) -> Result<Job, String> {
    let instance: String = setting(&mut row, "instance")?.unwrap_or_else(|| "serve".into());
    if instance.is_empty() || instance.chars().any(char::is_whitespace) {
        return Err("`instance` must be a nonempty name without whitespace".into());
    }
    let every: String = required(&mut row, "every")?;
    let schedule =
        ikigai_time::parse_schedule(&every).map_err(|e| format!("invalid `every`: {e}"))?;
    let principal: String = required(&mut row, "principal")?;
    let classifier_scopes: Vec<String> =
        setting(&mut row, "classifier_scopes")?.unwrap_or_default();
    unknown(&row)?;

    let mut scopes = vec![
        format!("urn:cap:layer:read:{}", policy.holding),
        format!("urn:cap:layer:read:{}", policy.examples),
        "urn:cap:net:localhost:11434/api/tags".into(),
        "urn:cap:net:localhost:11434/api/embed".into(),
    ];
    if mode == Mode::Live {
        scopes.push(format!("urn:cap:layer:take:{}", policy.holding));
        for layer in [&policy.spam, &policy.inquiry] {
            scopes.push(format!("urn:cap:layer:read:{layer}"));
            scopes.push(format!("urn:cap:layer:out:{layer}"));
        }
    }
    for scope in classifier_scopes {
        if Iri::parse(&scope).is_err() || scope.contains('*') || scope.starts_with("urn:cap:layer:")
        {
            return Err("`classifier_scopes` must contain exact non-layer scope IRIs".into());
        }
        scopes.push(scope);
    }
    let capability = Capability::scoped(scopes)
        .with_principal(&principal)
        .map_err(|e| format!("invalid `principal`: {e}"))?;
    Ok(Job {
        instance,
        schedule,
        capability,
    })
}

fn read() -> Result<Option<Config>, String> {
    let Some(home) = crate::config::config_home() else {
        return Ok(None);
    };
    let path = home.join(FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    parse(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn configured() -> Result<Option<&'static Config>, String> {
    static CONFIG: OnceLock<Result<Option<Config>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(read)
        .as_ref()
        .map(Option::as_ref)
        .map_err(Clone::clone)
}

pub(crate) fn check() -> Result<(), String> {
    configured().map(drop)
}

pub(crate) fn local_space() -> Option<Arc<dyn Space>> {
    configured()
        .unwrap_or_else(|err| panic!("{err}"))
        .map(|config| Arc::new(config.space(stderr_log)) as Arc<dyn Space>)
}

fn stderr_log(line: &str) {
    eprintln!("{line}");
}

impl Config {
    fn space(&self, log: impl Fn(&str) + Send + Sync + 'static) -> EndpointSpace {
        let space = match self.mode {
            Mode::Live => holding_space(self.policy.clone()),
            Mode::Shadow => EndpointSpace::new().bind(
                Exact::new(HOLDING_STAGE),
                Shadow {
                    policy: self.policy.clone(),
                    min_age: self.min_age,
                    log,
                },
            ),
        };
        space.named(iri(SPACE))
    }
}

fn iri(name: &str) -> Iri {
    Iri::parse(name).expect("fixed or validated IRI")
}

fn inline(text: &str) -> ArgRef {
    ArgRef::Inline(text.as_bytes().to_vec())
}

struct Shadow<L> {
    policy: Policy,
    min_age: u64,
    log: L,
}

#[async_trait]
impl<L: Fn(&str) + Send + Sync> Endpoint for Shadow<L> {
    async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
        if inv.request.verb != Verb::Sink {
            return Err(Error::InvalidArgument {
                name: "verb".into(),
                detail: "write to the holding stage to run one shadow pass".into(),
            });
        }
        let age = inv
            .optional_str("min-age")?
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| Error::InvalidArgument {
                name: "min-age".into(),
                detail: "expected a whole number of seconds".into(),
            })?
            .unwrap_or(self.min_age);
        let now = inv
            .now()
            .ok_or_else(|| Error::Endpoint("the holding stage needs a clock".into()))?
            .as_millis();
        let p = &self.policy;
        let examples = example::load(inv, &p.examples).await;
        let target = iri(&format!("urn:layer:{}:tuples", p.holding));
        let mut judged = 0;
        for row in layer::listed(inv, &p.holding).await? {
            if !date::millis(&row.created)
                .is_some_and(|created| now.saturating_sub(created) >= age.saturating_mul(1000))
            {
                continue;
            }
            // Never issue Delete, or read a receipt. Another worker may take the
            // tuple after the listing; a pending read then returns NotFound.
            let request = Request::new(Verb::Source, target.clone())
                .with_arg("tuple", inline(&row.subject))
                .with_arg("as", inline("application/ld+json"));
            let answer = match inv.issue(request).await {
                Ok(answer) => answer,
                Err(Error::NotFound(_)) => continue,
                Err(err) => return Err(err),
            };
            let doc: Value = serde_json::from_slice(&answer.bytes).map_err(|_| {
                Error::Endpoint("holding tuple did not answer with a JSON-LD graph".into())
            })?;
            let held = doc["@graph"]
                .as_array()
                .and_then(|nodes| layer::Held::from_graph(nodes));
            let Some(held) = held else {
                (self.log)(&shadow_line(
                    &row.subject,
                    "unjudged",
                    "unavailable",
                    "unreadable",
                ));
                continue;
            };
            let judgment = funnel::judge(inv, p, &held.text, &examples).await;
            let class = match judgment.verdict {
                Verdict::Spam => "spam",
                Verdict::Inquiry => "not-spam",
            };
            let score = match &judgment.reason {
                Reason::Example { score, .. } => format!("{score:.6}"),
                _ => "unavailable".into(),
            };
            (self.log)(&shadow_line(
                &held.id,
                class,
                &score,
                judgment.reason.word(),
            ));
            judged += 1;
        }
        Ok(Representation::new(
            ReprType::new("text/plain"),
            format!("Shadow judged {judged} holding tuples without moving them.\n"),
        ))
    }

    fn name(&self) -> &str {
        "inquiry-holding-stage"
    }

    fn describe(&self) -> Description {
        Description::new(self.name())
            .summary("Log what the holding stage would do, without taking or moving any tuples.")
            .verb(Verb::Sink)
            .input(
                ArgSpec::new("min-age")
                    .summary("Minimum tuple age in seconds, defaulting to the host setting.")
                    .optional()
                    .class("http://www.w3.org/2001/XMLSchema#nonNegativeInteger"),
            )
            .output("text/plain")
    }
}

fn shadow_line(id: &str, class: &str, score: &str, reason: &str) -> String {
    // Debug escaping keeps a tuple ID on one line and out of terminal control sequences.
    format!("ikigai: inquiry holding shadow id={id:?} would-be-class={class} score={score} reason={reason}")
}

struct Tick(u64);

#[async_trait]
impl Endpoint for Tick {
    async fn invoke(&self, inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
        let result = inv
            .issue(
                Request::new(Verb::Sink, iri(HOLDING_STAGE))
                    .with_arg("min-age", inline(&self.0.to_string())),
            )
            .await;
        if result.is_err() {
            // Some backend errors echo input. Don't copy those into the service log.
            eprintln!("ikigai: inquiry holding job failed to finish its pass");
        }
        result
    }

    fn name(&self) -> &str {
        "inquiry-holding-job"
    }

    fn describe(&self) -> Description {
        Description::new(self.name()).verb(Verb::Sink)
    }
}

fn job_space(min_age: u64) -> EndpointSpace {
    EndpointSpace::new().bind(Exact::new(JOB), Tick(min_age))
}

fn register(registry: &JobRegistry, job: &Job) -> Result<u64, String> {
    registry.schedule_persistent(
        JOB.into(),
        Verb::Sink,
        job.schedule.clone(),
        true,
        job.capability.clone(),
    )
}

/// Start the configured holding job for this serve instance. The job uses an isolated
/// kernel: it doesn't open the holding stage or the local Ollama to incoming callers.
pub fn start_for_serve(mounts: &[MountSpec]) -> Result<Option<JobRegistry>, String> {
    let Some(config) = configured()? else {
        return Ok(None);
    };
    let Some(job) = config
        .job
        .as_ref()
        .filter(|job| job.instance == crate::instance_name())
    else {
        return Ok(None);
    };
    let mounts = worker_mounts(config, mounts).map_err(|e| format!("{FILE}: {e}"))?;
    let ollama = EndpointSpace::new().bind(
        Exact::new(funnel::EMBED),
        ikigai_llm::EmbedBackend::new(
            ikigai_llm::OpenAiConfig::ollama(&config.policy.embed_model),
            Arc::new(crate::UreqTransport::default()),
        ),
    );
    let kernel =
        worker_kernel(config, mounts, ollama, stderr_log).with_clock(Arc::new(SystemClock));
    let registry = JobRegistry::new(Arc::new(ikigai_time::ThreadTimer), Arc::new(SystemClock))
        .with_sleep_clock(Arc::new(crate::HostSleepClock));
    registry.set_resolver(Arc::new(kernel));
    register(&registry, job).map_err(|e| format!("{FILE}: `job.every`: {e}"))?;
    Ok(Some(registry))
}

fn worker_kernel(
    config: &Config,
    mounts: Vec<MountSpec>,
    embed: EndpointSpace,
    log: impl Fn(&str) + Send + Sync + 'static,
) -> Kernel {
    let spaces: Vec<Arc<dyn Space>> = vec![
        Arc::new(config.space(log)),
        Arc::new(job_space(config.min_age)),
        Arc::new(embed),
    ];
    crate::host_kernel(crate::compose_mounts(spaces, mounts))
}

fn worker_mounts(config: &Config, mounts: &[MountSpec]) -> Result<Vec<MountSpec>, String> {
    let mut layers = mounts.iter().filter(|mount| {
        mount.kind != MountKind::Alias
            && mount.prefix == "urn:layer:"
            && mount.origin == config.layer_door
    });
    let layer = layers.next().filter(|_| layers.next().is_none()).ok_or_else(|| {
        "`layer_door` must name the target of exactly one override or prefer mount for urn:layer:".to_string()
    })?;
    let classifier = format!("urn:iki:classify:{}:answer", config.policy.classifier);
    let backend = mounts
        .iter()
        .filter(|m| {
            classifier.starts_with(&m.prefix)
                && (m.kind != MountKind::Alias || crate::alias_forwards_unchanged(&m.prefix))
        })
        .max_by_key(|m| (m.kind != MountKind::Alias, m.prefix.len()))
        .ok_or_else(|| {
            "`classifier` must name a backend whose answer IRI is mounted without rewriting"
                .to_string()
        })?;
    // Copy only these two routes. A more specific general mount cannot redirect
    // an owner's layer reads/writes to a different peer or replace the job itself.
    Ok([(layer, "urn:layer:".into()), (backend, classifier)]
        .map(|(from, prefix)| MountSpec {
            prefix,
            origin: from.origin.clone(),
            kind: MountKind::Override,
            resolver: Arc::clone(&from.resolver),
        })
        .into())
}

#[cfg(test)]
mod tests;
