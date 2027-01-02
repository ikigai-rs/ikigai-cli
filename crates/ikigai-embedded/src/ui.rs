//! Shared UI resources, with an optional published, read-only override directory.
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use ikigai_core::{
    Capability, Description, Endpoint, EndpointSpace, Error, Fallback, Invocation, Kernel,
    Representation, Request, Resolution, Result, Scope, Space, SpaceEntry, UriTemplate, Verb,
};
use notify::{RecursiveMode, Watcher};

// External disk state has its own thread: this resource deliberately has no write verb.
const DISK: &str = "urn:iki:ui:disk:";

fn disk_thread(resource: &str) -> String {
    format!(
        "{DISK}{}",
        resource
            .strip_prefix(ikigai_ui::DIR)
            .expect("UI directory resource")
    )
}

fn directory() -> Option<PathBuf> {
    let path = crate::config::config_home()?.join("ui");
    path.is_dir().then_some(path)
}

pub(super) fn space() -> impl Space {
    let mut spaces: Vec<Arc<dyn Space>> = vec![Arc::new(Served(ikigai_ui::space()))];
    if let Some(root) = directory() {
        spaces.push(Arc::new(EndpointSpace::new().bind(
            UriTemplate::parse("urn:iki:ui:dir:{path}").expect("valid UI directory template"),
            PublishedDirectory {
                // Publishing this directory authorizes reads, never writes. This private
                // grant is used only by the jailed file reader, never by a sub-request.
                read: Capability::scoped([format!("urn:cap:fs:read:{}", root.display())]),
                files: ikigai_fs::FileEndpoint::new(root).cacheable(),
            },
        )));
    }
    ReadOnlyUi {
        inner: Fallback::new(spaces),
        endpoints: Mutex::new(HashMap::new()),
    }
}

/// The ikigai-ui resources this host serves beyond the shell's own artifacts, by endpoint
/// name: the rendered tokens, the palettes, and the theme and page choosers.
const SERVED_EXTRA: [&str; 4] = [
    "ui-tokens-css",
    "ui-palette",
    "ui-theme-chooser",
    "ui-chooser",
];

/// Whether this host serves the ikigai-ui endpoint named `name`: every bundled shell
/// artifact ikigai-ui declares ([`ikigai_ui::ARTIFACTS`]: the shell template, its script,
/// htmx, the tokens template, the opt-in base stylesheet and the scene renderer the shell
/// links),
/// so the shell keeps working as ikigai-ui grows it, plus [`SERVED_EXTRA`].
/// `tests/conformance.rs` pins the resulting set.
fn served(name: &str) -> bool {
    SERVED_EXTRA.contains(&name) || ikigai_ui::ARTIFACTS.iter().any(|a| a.id == name)
}

/// `ikigai_ui::space()` narrowed to what [`served`] admits, in all three of resolution, entries and
/// topology, so the catalog, the manifold and a dumped arrangement describe exactly what
/// resolves. ★ ikigai-ui 0.5.1 binds 58 more resources in the same space (screens, lenses,
/// forms, and the `outline`, `sexpr` and `lisp` compilers). Two of them, the base stylesheet
/// and the scene renderer, are shell artifacts and are served. A pin taken for the shell's
/// restart retry must not quietly add the other 56 to every cli kernel; which of them the REPL
/// should offer is its own decision. ikigai-gonk narrows the same space the same way
/// (its `doors.rs`, `UiShared`), and ikigai-ui offering this narrowed space itself would
/// retire both copies.
struct Served(ikigai_core::EndpointSpace);

impl Space for Served {
    fn resolve(&self, request: &Request, scope: &Scope) -> Resolution {
        match self.0.resolve(request, scope) {
            Resolution::Hit(hit) if served(hit.endpoint.name()) => Resolution::Hit(hit),
            _ => Resolution::Miss,
        }
    }

    fn entries(&self) -> Option<Vec<SpaceEntry>> {
        Some(
            self.0
                .entries()?
                .into_iter()
                .filter(|entry| served(&entry.endpoint))
                .collect(),
        )
    }

    /// The same filter as [`entries`](Space::entries); the gaps pass on whole (ledger #5550).
    fn enumerate(&self) -> ikigai_core::Enumeration {
        let mut listing = self.0.enumerate();
        listing.entries.retain(|entry| served(&entry.endpoint));
        listing
    }

    fn id(&self) -> Option<ikigai_core::Iri> {
        self.0.id()
    }

    fn topology(&self) -> ikigai_core::Topology {
        let mut topology = self.0.topology();
        if let ikigai_core::SpaceKind::EndpointSpace { doors } = &mut topology.kind {
            doors.retain(|door| served(&door.endpoint));
        }
        topology
    }
}

struct ReadOnlyUi {
    inner: Fallback,
    // Keep one adapter per endpoint so harvesting and rebuilding a declared arrangement
    // preserve endpoint identity, just as resolving the built-in arrangement does.
    endpoints: Mutex<HashMap<usize, Arc<dyn Endpoint>>>,
}

impl Space for ReadOnlyUi {
    fn resolve(&self, request: &Request, scope: &Scope) -> Resolution {
        self.inner.resolve(request, scope).map_endpoint(|endpoint| {
            let key = Arc::as_ptr(&endpoint) as *const () as usize;
            let mut endpoints = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                endpoints
                    .entry(key)
                    .or_insert_with(|| Arc::new(ReadOnlyEndpoint(endpoint))),
            )
        })
    }

    fn entries(&self) -> Option<Vec<SpaceEntry>> {
        self.inner.entries()
    }

    fn enumerate(&self) -> ikigai_core::Enumeration {
        self.inner.enumerate()
    }

    fn topology(&self) -> ikigai_core::Topology {
        self.inner.topology()
    }
}

struct ReadOnlyEndpoint(Arc<dyn Endpoint>);

#[async_trait::async_trait]
impl Endpoint for ReadOnlyEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if !matches!(inv.request.verb, Verb::Source | Verb::Meta) {
            return Err(Error::Denied("UI resources are read-only".into()));
        }
        self.0.invoke(inv).await
    }

    async fn invoke_body(&self, inv: &Invocation<'_>) -> Result<Representation<ikigai_core::Body>> {
        if !matches!(inv.request.verb, Verb::Source | Verb::Meta) {
            return Err(Error::Denied("UI resources are read-only".into()));
        }
        self.0.invoke_body(inv).await
    }

    fn name(&self) -> &str {
        self.0.name()
    }
    fn describe(&self) -> Description {
        self.0.describe()
    }

    fn describe_outcome(&self) -> ikigai_core::DescribeOutcome {
        self.0.describe_outcome()
    }

    fn forwards(&self) -> Option<ikigai_core::Forward> {
        self.0.forwards()
    }

    fn meta_failure(&self) -> Option<Error> {
        self.0.meta_failure()
    }

    fn checks_arguments_remotely(&self) -> bool {
        self.0.checks_arguments_remotely()
    }
}

struct PublishedDirectory {
    files: ikigai_fs::FileEndpoint,
    read: Capability,
}

#[async_trait::async_trait]
impl Endpoint for PublishedDirectory {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Denied("UI overrides are read-only".into()));
        }
        let mut published = inv.with_bindings(inv.bindings);
        published.capability = &self.read;
        self.files
            .invoke(&published)
            .await
            .map(|repr| repr.depends_on(disk_thread(inv.request.target.as_str())))
    }

    async fn invoke_body(&self, inv: &Invocation<'_>) -> Result<Representation<ikigai_core::Body>> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Denied("UI overrides are read-only".into()));
        }
        let mut published = inv.with_bindings(inv.bindings);
        published.capability = &self.read;
        self.files
            .invoke_body(&published)
            .await
            .map(|repr| repr.depends_on(disk_thread(inv.request.target.as_str())))
    }

    fn name(&self) -> &str {
        "ui-directory"
    }

    fn describe(&self) -> Description {
        self.published(self.files.describe())
    }

    /// The file reader's own outcome, with [`describe`](Endpoint::describe)'s edits applied
    /// to a described answer (ledger #5550).
    fn describe_outcome(&self) -> ikigai_core::DescribeOutcome {
        match self.files.describe_outcome() {
            ikigai_core::DescribeOutcome::Described(description) => {
                ikigai_core::DescribeOutcome::Described(self.published(description))
            }
            other => other,
        }
    }
}

impl PublishedDirectory {
    /// Retain the file reader's path grammar, output and failure contracts, but expose
    /// only the published read. A root caller cannot reach its Sink or Delete either.
    fn published(&self, mut description: Description) -> Description {
        description.id = self.name().to_string();
        description.title = "Published UI overrides".to_string();
        description.summary =
            "Read-only files under the config home's ui directory, with the file jail's path and symlink checks.".to_string();
        description.verbs = vec![Verb::Source, Verb::Meta];
        description
            .inputs
            .retain(|a| a.name == "path" || a.name == "as");
        description.requires.clear();
        description.actions.retain(|a| a.verb == Verb::Source);
        for action in &mut description.actions {
            action.requires.clear();
        }
        description
    }
}

/// Held with the workspace watch, so both namespaces stay fresh for the same lifetime.
pub(super) fn watch(
    kernel: Weak<Kernel>,
) -> std::result::Result<Option<notify::RecommendedWatcher>, String> {
    let Some(root) = directory() else {
        return Ok(None);
    };
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let prefix = root.clone();
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        let (Ok(event), Some(kernel)) = (event, kernel.upgrade()) else {
            return;
        };
        react_to_event(&kernel, &prefix, &event);
    })
    .map_err(|e| e.to_string())?;
    watcher
        .watch(&root, RecursiveMode::Recursive)
        .map_err(|e| format!("{}: {e}", root.display()))?;
    Ok(Some(watcher))
}

fn react_to_event(kernel: &Kernel, prefix: &std::path::Path, event: &notify::Event) {
    if event.need_rescan() {
        for thread in crate::cached_threads(kernel, ikigai_ui::DIR)
            .into_iter()
            .chain(crate::cached_threads(kernel, DISK))
        {
            kernel.cut(thread);
        }
    } else if !event.kind.is_access() {
        for path in &event.paths {
            if crate::is_staging_path(path) {
                continue;
            }
            if let Some(thread) = crate::file_thread(prefix, path) {
                let resource = thread.replacen("urn:file:", ikigai_ui::DIR, 1);
                kernel.cut(disk_thread(&resource));
                kernel.cut(resource);
            }
        }
    }
}

#[cfg(test)]
mod watcher_tests {
    use super::*;
    use notify::event::{Event, EventKind, ModifyKind, RenameMode};
    use std::sync::Arc;

    #[test]
    #[allow(clippy::disallowed_methods)] // internal: a test fixture's kernel; it routes no user arguments
    fn rename_skips_staging_name_but_cuts_both_ui_threads_for_destination() {
        let root = std::env::temp_dir();
        let kernel = Kernel::new(Arc::new(ikigai_fs::cacheable_space(&root)));
        react_to_event(
            &kernel,
            &root,
            &Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(root.join(".ikigai-fs-0123456789abcdef0123456789abcdef.tmp"))
                .add_path(root.join("notes.txt")),
        );
        let request = ikigai_core::Request::new(
            ikigai_core::Verb::Source,
            ikigai_core::Iri::parse("urn:kernel:threads").unwrap(),
        );
        let (answer, _) = ikigai_resolve::Resolver::issue(&kernel, request).unwrap();
        let threads = String::from_utf8(answer.bytes).unwrap();
        assert!(!threads.contains(".ikigai-fs-"), "{threads}");
        assert!(
            threads.contains(&format!("{}notes.txt", ikigai_ui::DIR)),
            "{threads}"
        );
        assert!(
            threads.contains(&disk_thread(&format!("{}notes.txt", ikigai_ui::DIR))),
            "{threads}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarding_doubles::{assert_outcome_forwarded, UnresolvedDoor};

    #[test]
    fn the_read_only_ui_forwards_enumeration() {
        ikigai_core::assert_enumerate_forwarded(|inner| {
            Arc::new(ReadOnlyUi {
                inner: Fallback::new(vec![inner]),
                endpoints: Mutex::new(HashMap::new()),
            })
        });
    }

    #[test]
    fn a_read_only_door_stays_unresolved() {
        assert_outcome_forwarded(&ReadOnlyEndpoint(Arc::new(UnresolvedDoor)));
    }

    #[test]
    fn the_served_ui_lists_what_its_entries_list() {
        let served = Served(ikigai_ui::space());
        let listing = served.enumerate();
        assert_eq!(Some(listing.entries), served.entries());
        assert!(listing.gaps.is_empty());
    }

    #[test]
    fn the_published_directory_describes_its_outcome_as_it_describes() {
        let published = PublishedDirectory {
            files: ikigai_fs::FileEndpoint::new(std::env::temp_dir()),
            read: Capability::root(),
        };
        assert_eq!(
            published.describe_outcome(),
            ikigai_core::DescribeOutcome::Described(published.describe())
        );
    }
}
