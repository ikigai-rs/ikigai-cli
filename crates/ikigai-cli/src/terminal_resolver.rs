//! Terminal face policy, applied only to the CLI engine's requests.
//!
//! When the process's stdout is a terminal, a `source` with no `as` asks for text/plain
//! if the target's contract offers it, every stage of a pipeline included (cli PR 740 pins
//! that a pipe stage reads its text face on a terminal). When stdout
//! is a pipe or a file (`ikigai -c 'source …' | jq`, a job writing a file), the request goes
//! through unchanged and gets the target's own default face, as it did before 0.5.2 (ledger
//! #3838). An explicit `as` always wins. The underlying kernel, HTTP door, and nested
//! endpoint requests keep their defaults.
//!
//! The policy runs through the engine's presentation hooks
//! ([`Resolver::needs_request_contract`] and [`Resolver::prepare_request`], ikigai-engine PR 55,
//! ledger #3420): the engine reads the target's contract ONCE, before it issues anything,
//! reusing its argument-routing read, and the adapter issues no request of its own. It used
//! to read the contract again inside every `issue_*`, which `trace` recorded as a second root
//! beside the real request. The hooks also say whether a request is the command's OUTPUT;
//! this adapter does not use that yet, so a pipe stage keeps reading its text face as before
//! (narrowing the rule to the output is ledger #3417's open question).

use std::sync::Arc;

use async_trait::async_trait;
use ikigai_core::{
    ArgRef, Body, Capability, Description, Error, Provenance, Representation, Request, Scope,
    SpaceEntry, Tracer, Verb,
};
use ikigai_resolve::{CacheStatus, RequestContext, Resolver, RunContext};

pub struct TerminalResolver<R> {
    inner: R,
    /// Whether the policy applies: stdout is a terminal. The one gate, read by
    /// [`TerminalResolver::applies`].
    terminal: bool,
}

impl<R> TerminalResolver<R> {
    /// The adapter for this process: the policy applies only when stdout is a terminal.
    pub fn for_stdout(inner: R) -> Self {
        use std::io::IsTerminal;
        Self::new(inner, std::io::stdout().is_terminal())
    }

    /// The adapter with the terminal decision made by the caller.
    pub fn new(inner: R, terminal: bool) -> Self {
        Self { inner, terminal }
    }

    /// Whether the policy applies to `request`: stdout is a terminal and the request is a
    /// `source` with no `as`.
    fn applies(&self, request: &Request) -> bool {
        self.terminal && untyped_source(request)
    }
}

fn untyped_source(request: &Request) -> bool {
    request.verb == Verb::Source && !request.args.contains_key("as")
}

/// `request` with `as=text/plain` when it is an untyped `source` and `contract`'s Source
/// action offers that face (its `as` input's `one_of` list, else its outputs), spelled as
/// the contract declares it. Anything else, or no contract, leaves the request unchanged.
fn terminal_request(mut request: Request, contract: Option<&Description>) -> Request {
    if !untyped_source(&request) {
        return request;
    }
    let action = contract.and_then(|d| {
        d.action_specs()
            .into_iter()
            .find(|a| a.verb == Verb::Source)
    });
    let face = action.and_then(|a| {
        let faces = a
            .inputs
            .iter()
            .find(|i| i.name == "as")
            .filter(|i| !i.one_of.is_empty())
            .map(|i| &i.one_of)
            .unwrap_or(&a.outputs);
        faces
            .iter()
            .find(|face| {
                face.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("text/plain")
            })
            .cloned()
    });
    if let Some(face) = face {
        request
            .args
            .insert("as".into(), ArgRef::Inline(face.into_bytes()));
    }
    request
}

/// Every `issue_*` passes straight through: the engine prepared the request before issuing
/// it, so the adapter adds no request of its own (not even a cached Meta read, which a
/// tracer would record as a root of its own).
#[async_trait]
impl<R: Resolver> Resolver for TerminalResolver<R> {
    fn needs_request_contract(&self, request: &Request, is_output: bool) -> bool {
        self.applies(request) || self.inner.needs_request_contract(request, is_output)
    }

    fn prepare_request(&self, request: Request, context: RequestContext<'_>) -> Request {
        let request = self.inner.prepare_request(request, context);
        if self.applies(&request) {
            terminal_request(request, context.contract)
        } else {
            request
        }
    }

    fn issue(&self, request: Request) -> Result<(Representation, CacheStatus), Error> {
        self.inner.issue(request)
    }

    fn issue_as(
        &self,
        request: Request,
        capability: &Capability,
    ) -> Result<(Representation, CacheStatus), Error> {
        self.inner.issue_as(request, capability)
    }

    fn issue_as_in_run(
        &self,
        request: Request,
        capability: &Capability,
        run: &RunContext,
    ) -> Result<(Representation, CacheStatus), Error> {
        self.inner.issue_as_in_run(request, capability, run)
    }

    async fn issue_as_async(
        &self,
        request: Request,
        capability: &Capability,
    ) -> Result<(Representation, CacheStatus), Error> {
        self.inner.issue_as_async(request, capability).await
    }

    async fn issue_body_as_in_run(
        &self,
        request: Request,
        capability: &Capability,
        run: &RunContext,
    ) -> Result<(Representation<Body>, CacheStatus), Error> {
        self.inner
            .issue_body_as_in_run(request, capability, run)
            .await
    }

    async fn issue_as_async_with_incoming(
        &self,
        request: Request,
        capability: &Capability,
        incoming: Provenance,
    ) -> Result<(Representation, CacheStatus), Error> {
        self.inner
            .issue_as_async_with_incoming(request, capability, incoming)
            .await
    }

    async fn issue_as_async_in(
        &self,
        request: Request,
        capability: &Capability,
        incoming: Option<Provenance>,
        scope: Scope,
    ) -> Result<(Representation, CacheStatus), Error> {
        self.inner
            .issue_as_async_in(request, capability, incoming, scope)
            .await
    }

    async fn issue_attached_in(
        &self,
        request: Request,
        capability: &Capability,
        incoming: Option<Provenance>,
        scope: Scope,
        attach: Option<(String, Body)>,
    ) -> Result<(Representation, CacheStatus), Error> {
        self.inner
            .issue_attached_in(request, capability, incoming, scope, attach)
            .await
    }

    async fn issue_body_attached_in(
        &self,
        request: Request,
        capability: &Capability,
        incoming: Option<Provenance>,
        scope: Scope,
        attach: Option<(String, Body)>,
    ) -> Result<(Representation<Body>, CacheStatus), Error> {
        self.inner
            .issue_body_attached_in(request, capability, incoming, scope, attach)
            .await
    }

    fn set_tracer(&self, tracer: Arc<dyn Tracer>) {
        self.inner.set_tracer(tracer);
    }

    fn clear_tracer(&self) {
        self.inner.clear_tracer();
    }

    fn is_cached(&self, request: &Request, capability: &Capability) -> bool {
        self.inner.is_cached(request, capability)
    }

    // The engine's `cache` command prepares its request as output before probing, so the
    // probe sees the same face the read would use.
    fn is_cached_in(&self, request: &Request, capability: &Capability, scope: &Scope) -> bool {
        self.inner.is_cached_in(request, capability, scope)
    }

    fn entries(&self) -> Option<Vec<SpaceEntry>> {
        self.inner.entries()
    }

    fn try_entries(&self) -> Result<Option<Vec<SpaceEntry>>, Error> {
        self.inner.try_entries()
    }

    fn transport(&self) -> String {
        self.inner.transport()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikigai_core::Iri;

    /// The adapter as it is when stdout is a terminal.
    fn terminal<R>(inner: R) -> TerminalResolver<R> {
        TerminalResolver::new(inner, true)
    }

    struct JsonRenderer;
    impl ikigai_core::MetaRenderer for JsonRenderer {
        fn render(
            &self,
            description: &ikigai_core::Description,
            _: &ikigai_core::ReprType,
        ) -> Result<Representation, Error> {
            Ok(Representation::new(
                ikigai_core::ReprType::new("application/json"),
                serde_json::to_vec(description).unwrap(),
            ))
        }
    }

    fn page(description: ikigai_core::Description) -> ikigai_core::FnEndpoint {
        ikigai_core::FnEndpoint::new("page", |inv: &ikigai_core::Invocation<'_>| {
            let face = inv.inline_str("as").unwrap_or("text/html");
            Ok(
                Representation::new(ikigai_core::ReprType::new(face), face.as_bytes().to_vec())
                    .cacheable(),
            )
        })
        .with_description(description)
    }

    fn page_kernel(description: ikigai_core::Description) -> ikigai_core::Kernel {
        ikigai_core::Kernel::with_meta_renderer(
            Arc::new(
                ikigai_core::EndpointSpace::new()
                    .bind(ikigai_core::Exact::new("urn:test:page"), page(description)),
            ),
            Arc::new(JsonRenderer),
        )
    }

    fn two_faces() -> ikigai_core::Description {
        ikigai_core::Description::new("page")
            .verb(Verb::Source)
            .output("text/html")
            .output("text/plain")
    }

    fn output(engine: &ikigai_engine::Engine, command: &str) -> String {
        match engine.eval(command) {
            ikigai_engine::Action::Output(entry) => entry.result.unwrap(),
            _ => panic!("expected output for {command}"),
        }
    }

    /// The trace's root lines: one per top-level invocation the tracer recorded.
    fn trace_roots(engine: &ikigai_engine::Engine, iri: &str) -> Vec<String> {
        output(engine, &format!("trace {iri}"))
            .lines()
            .filter(|line| line.starts_with(iri))
            .map(str::to_string)
            .collect()
    }

    /// The bug this adapter's move to the engine hooks fixes: `trace` printed a second root,
    /// the adapter's own Meta read of the contract, beside the real request. One root now,
    /// whether or not the target offers a text face, on the first trace and on a repeat.
    #[test]
    fn trace_records_only_the_traced_request() {
        for description in [
            two_faces(),
            ikigai_core::Description::new("page")
                .verb(Verb::Source)
                .output("text/html"),
        ] {
            let engine = ikigai_engine::Engine::new(terminal(page_kernel(description)));
            for pass in ["first", "repeat"] {
                let roots = trace_roots(&engine, "urn:test:page");
                assert_eq!(roots.len(), 1, "{pass}: {roots:?}");
            }
        }
    }

    #[test]
    fn without_a_contract_the_request_is_unchanged() {
        let request = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap());
        assert_eq!(terminal_request(request.clone(), None), request);
        let resolver = terminal(page_kernel(two_faces()));
        let context = RequestContext {
            contract: None,
            is_output: true,
        };
        assert_eq!(resolver.prepare_request(request.clone(), context), request);
    }

    #[test]
    fn only_an_untyped_source_on_a_terminal_asks_for_a_contract() {
        let request = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap());
        let on_terminal = terminal(page_kernel(two_faces()));
        assert!(on_terminal.needs_request_contract(&request, true));
        assert!(on_terminal.needs_request_contract(&request, false));
        let typed = request
            .clone()
            .with_arg("as", ArgRef::Inline(b"text/html".to_vec()));
        assert!(!on_terminal.needs_request_contract(&typed, true));
        let piped = TerminalResolver::new(page_kernel(two_faces()), false);
        assert!(!piped.needs_request_contract(&request, true));
        // A pipe stage (not the output) reads its text face too, as cli PR 740 pins.
        let contract = two_faces();
        let context = RequestContext {
            contract: Some(&contract),
            is_output: false,
        };
        let prepared = on_terminal.prepare_request(request.clone(), context);
        assert_eq!(
            prepared.args.get("as"),
            Some(&ArgRef::Inline(b"text/plain".to_vec()))
        );
    }

    #[test]
    fn the_selected_face_preserves_its_declared_parameters_and_spelling() {
        use ikigai_core::{ArgSpec, Description};

        for face in ["text/plain;charset=utf-8", "Text/Plain"] {
            let engine = ikigai_engine::Engine::new(terminal(page_kernel(
                Description::new("page")
                    .verb(Verb::Source)
                    .input(ArgSpec::new("as").optional().one_of(["text/html", face]))
                    .output("text/html"),
            )));
            assert_eq!(output(&engine, "source urn:test:page"), face);
        }
    }

    /// Stdout a pipe or a file (ledger #3838): the target keeps its default face, and every
    /// issue path passes straight through.
    #[test]
    fn off_a_terminal_an_untyped_source_keeps_its_default_face() {
        use futures::executor::block_on;

        let piped = Arc::new(TerminalResolver::new(page_kernel(two_faces()), false));
        let request = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap());
        let capability = Capability::root();
        let run = RunContext::default();
        let sync = piped.issue(request.clone()).unwrap().0.bytes;
        let asynchronous =
            block_on(piped.issue_as_async_in(request.clone(), &capability, None, Scope::default()))
                .unwrap()
                .0
                .bytes;
        let body = block_on(async {
            piped
                .issue_body_as_in_run(request.clone(), &capability, &run)
                .await
                .unwrap()
                .0
                .bytes
                .collect(1024)
                .await
                .unwrap()
        });
        for (path, bytes) in [
            ("sync", sync.as_slice()),
            ("async", asynchronous.as_slice()),
            ("body", body.as_ref()),
        ] {
            assert_eq!(bytes, b"text/html", "{path}");
        }
        let engine = ikigai_engine::Engine::new(piped);
        assert_eq!(output(&engine, "source urn:test:page"), "text/html");
        // The same adapter on a terminal picks the text face.
        let on_terminal = ikigai_engine::Engine::new(terminal(page_kernel(two_faces())));
        assert_eq!(output(&on_terminal, "source urn:test:page"), "text/plain");
    }

    /// Audit ledger #3417, part one: routing and face selection share ONE contract read.
    #[test]
    fn audit_routing_and_face_selection_fetch_one_contract() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountMeta {
            kernel: ikigai_core::Kernel,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl Resolver for CountMeta {
            fn issue(&self, request: Request) -> Result<(Representation, CacheStatus), Error> {
                if request.verb == Verb::Meta {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                }
                Resolver::issue(&self.kernel, request)
            }
            async fn issue_as_async(
                &self,
                request: Request,
                capability: &Capability,
            ) -> Result<(Representation, CacheStatus), Error> {
                if request.verb == Verb::Meta {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                }
                self.kernel.issue_as_async(request, capability).await
            }
            fn is_cached(&self, request: &Request, capability: &Capability) -> bool {
                self.kernel.is_cached(request, capability)
            }
            fn entries(&self) -> Option<Vec<SpaceEntry>> {
                self.kernel.entries()
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let engine = ikigai_engine::Engine::new(terminal(CountMeta {
            kernel: page_kernel(
                ikigai_core::Description::new("page")
                    .verb(Verb::Source)
                    .input(ikigai_core::ArgSpec::new("name").optional())
                    .output("text/html")
                    .output("text/plain"),
            ),
            calls: calls.clone(),
        }));
        assert_eq!(
            output(&engine, "source urn:test:page name=example"),
            "text/plain"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Audit ledger #3417, part two, still open: on a terminal the by-value pipe hands the
    /// consumer the text face and the by-reference pipe the default one. Unchanged by the move
    /// to the engine hooks.
    #[test]
    #[ignore = "audit #3417: by-reference pipe bypasses terminal face selection"]
    fn audit_reference_and_value_pipes_receive_the_same_face() {
        use ikigai_core::{
            ArgSpec, AsyncFnEndpoint, Description, EndpointSpace, Exact, FnEndpoint, Kernel,
            ReprType,
        };

        let description = || {
            Description::new("copy")
                .verb(Verb::Source)
                .input(ArgSpec::new("content"))
        };
        let copy_bytes = FnEndpoint::new("copy-bytes", |inv| {
            Ok(Representation::new(
                ReprType::new("text/plain"),
                inv.inline_arg("content")?.to_vec(),
            ))
        })
        .with_description(description());
        let copy_reference = AsyncFnEndpoint::new("copy-reference", |inv| {
            Box::pin(async move {
                let body = inv.content_body("content").await?;
                Ok(Representation::new(
                    ReprType::new("text/plain"),
                    inv.collect(body).await?.to_vec(),
                ))
            })
        })
        .with_description(
            description()
                .transreptor(["text/html", "text/plain"], ["text/plain"])
                .incremental(),
        );
        let engine = ikigai_engine::Engine::new(terminal(Kernel::with_meta_renderer(
            Arc::new(
                EndpointSpace::new()
                    .bind(Exact::new("urn:test:page"), page(two_faces()))
                    .bind(Exact::new("urn:test:copy-bytes"), copy_bytes)
                    .bind(Exact::new("urn:test:copy-reference"), copy_reference),
            ),
            Arc::new(JsonRenderer),
        )));
        let by_value = output(&engine, "source urn:test:page | urn:test:copy-bytes");
        let by_reference = output(&engine, "source urn:test:page | urn:test:copy-reference");
        assert_eq!(by_value, by_reference);
    }

    #[test]
    fn rebinding_invalidates_the_contract_and_keeps_terminal_cache_identity_separate() {
        use ikigai_core::{Description, EndpointSpace, Kernel, Resolution, Space};
        use std::sync::Mutex;

        struct Rebindable(Mutex<Arc<dyn Space>>);
        impl Space for Rebindable {
            fn resolve(&self, request: &Request, scope: &Scope) -> Resolution {
                self.0.lock().unwrap().resolve(request, scope)
            }
        }
        let binding = |text| {
            let mut description = Description::new("page")
                .verb(Verb::Source)
                .output("text/html");
            if text {
                description = description.output("text/plain");
            }
            Arc::new(
                EndpointSpace::new()
                    .bind(ikigai_core::Exact::new("urn:test:page"), page(description)),
            ) as Arc<dyn Space>
        };
        let space = Arc::new(Rebindable(Mutex::new(binding(true))));
        let kernel = Arc::new(Kernel::with_meta_renderer(
            space.clone(),
            Arc::new(JsonRenderer),
        ));
        let engine = ikigai_engine::Engine::new(terminal(kernel.clone()));
        let request = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap());
        assert_eq!(kernel.issue(request.clone()).unwrap().0.bytes, b"text/html");
        assert_eq!(output(&engine, "source urn:test:page"), "text/plain");
        assert_eq!(kernel.issue(request.clone()).unwrap().0.bytes, b"text/html");
        for (text, expected) in [(false, "text/html"), (true, "text/plain")] {
            *space.0.lock().unwrap() = binding(text);
            kernel.bindings_changed();
            assert_eq!(output(&engine, "source urn:test:page"), expected);
            assert_eq!(kernel.issue(request.clone()).unwrap().0.bytes, b"text/html");
        }
    }

    #[test]
    fn an_explicit_attached_as_is_preserved_by_both_attachment_methods() {
        use futures::executor::block_on;
        use ikigai_core::{ArgSpec, Description};

        let resolver = terminal(page_kernel(
            Description::new("page")
                .verb(Verb::Source)
                .input(
                    ArgSpec::new("as")
                        .optional()
                        .one_of(["text/html", "text/plain"]),
                )
                .output("text/html")
                .output("text/plain"),
        ));
        let request = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap());
        let capability = Capability::root();
        let attachment = || Some(("as".into(), Body::from(b"text/html".to_vec())));
        let bytes = block_on(resolver.issue_attached_in(
            request.clone(),
            &capability,
            None,
            Scope::default(),
            attachment(),
        ))
        .unwrap();
        assert_eq!(bytes.0.bytes, b"text/html");
        let body = block_on(async {
            resolver
                .issue_body_attached_in(request, &capability, None, Scope::default(), attachment())
                .await
                .unwrap()
                .0
                .bytes
                .collect(1024)
                .await
                .unwrap()
        });
        assert_eq!(body.as_ref(), b"text/html");
    }

    #[test]
    fn another_html_family_uses_its_declared_text_face() {
        let kernel = Arc::new(page_kernel(two_faces()));
        let engine = ikigai_engine::Engine::new(Arc::new(terminal(Arc::clone(&kernel))));
        assert_eq!(output(&engine, "source urn:test:page"), "text/plain");
        assert_eq!(
            output(&engine, "source urn:test:page as=text/html"),
            "text/html"
        );
        assert_eq!(output(&engine, "cache urn:test:page"), "cached");
        assert_eq!(
            output(&ikigai_engine::Engine::new(kernel), "source urn:test:page"),
            "text/html"
        );
    }

    #[test]
    fn a_resource_without_a_text_face_keeps_its_default() {
        let engine = ikigai_engine::Engine::new(terminal(page_kernel(
            ikigai_core::Description::new("page")
                .verb(Verb::Source)
                .output("text/html"),
        )));
        assert_eq!(output(&engine, "source urn:test:page"), "text/html");
        assert_eq!(output(&engine, "cache urn:test:page"), "cached");
    }

    #[test]
    fn the_as_inputs_one_of_list_takes_precedence_over_outputs() {
        use ikigai_core::{ArgSpec, Description};
        for (faces, expected) in [
            (vec!["text/html"], "text/html"),
            (vec!["text/html", "text/plain"], "text/plain"),
        ] {
            let engine = ikigai_engine::Engine::new(terminal(page_kernel(
                Description::new("page")
                    .verb(Verb::Source)
                    .output("text/html")
                    .output("text/plain")
                    .input(
                        ArgSpec::new("as")
                            .optional()
                            .one_of(faces)
                            .default_value("text/html"),
                    ),
            )));
            assert_eq!(output(&engine, "source urn:test:page"), expected);
        }
    }

    #[test]
    fn the_contract_and_cache_probe_use_the_requests_scope_and_capability() {
        use ikigai_core::{Description, EndpointSpace, Exact};
        let kernel = Arc::new(page_kernel(
            Description::new("root")
                .verb(Verb::Source)
                .output("text/html"),
        ));
        let scope = Scope::default().with_named(
            Iri::parse("urn:test:corridor").unwrap(),
            Arc::new(
                EndpointSpace::new().bind(
                    Exact::new("urn:test:page"),
                    page(
                        Description::new("scoped")
                            .verb(Verb::Source)
                            .output("text/html")
                            .output("text/plain"),
                    ),
                ),
            ),
        );
        let resolver = Arc::new(terminal(kernel));
        let capability = Capability::scoped(["urn:cap:test"]);
        let engine =
            ikigai_engine::Engine::with_identity(Arc::clone(&resolver), capability.clone())
                .with_scope(scope);
        assert_eq!(output(&engine, "cache urn:test:page"), "not cached");
        assert_eq!(output(&engine, "source urn:test:page"), "text/plain");
        assert_eq!(output(&engine, "cache urn:test:page"), "cached");
        let root = ikigai_engine::Engine::with_identity(resolver, capability);
        assert_eq!(output(&root, "cache urn:test:page"), "not cached");
        assert_eq!(output(&root, "source urn:test:page"), "text/html");
    }

    #[test]
    fn an_unreadable_contract_keeps_the_original_request() {
        #[allow(clippy::disallowed_methods)]
        // internal: a test fixture's kernel; it routes no user arguments
        let engine = ikigai_engine::Engine::new(terminal(ikigai_core::Kernel::new(Arc::new(
            ikigai_core::EndpointSpace::new().bind(
                ikigai_core::Exact::new("urn:test:page"),
                page(
                    ikigai_core::Description::new("page")
                        .verb(Verb::Source)
                        .output("text/plain"),
                ),
            ),
        ))));
        assert_eq!(output(&engine, "source urn:test:page"), "text/html");
    }

    #[test]
    fn explicit_faces_and_non_source_requests_are_preserved() {
        let contract = ikigai_core::Description::new("page")
            .verb(Verb::Source)
            .output("text/plain");
        for (verb, target) in [
            (Verb::Meta, "urn:runbook:basics"),
            (Verb::Sink, "urn:runbook:basics"),
            (Verb::Delete, "urn:runbook:basics"),
        ] {
            let request = Request::new(verb, Iri::parse(target).unwrap());
            assert_eq!(terminal_request(request.clone(), Some(&contract)), request);
        }
        for face in ["text/html", "application/json", "", "unsupported/type"] {
            let request = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap())
                .with_arg("as", ArgRef::Inline(face.as_bytes().to_vec()));
            assert_eq!(terminal_request(request.clone(), Some(&contract)), request);
        }
    }

    #[test]
    fn cache_probes_use_the_same_face_as_resolution() {
        use ikigai_core::{EndpointSpace, Exact, FnEndpoint, Kernel, ReprType};

        let kernel = Arc::new(Kernel::with_meta_renderer(
            Arc::new(
                EndpointSpace::new().bind(
                    Exact::new("urn:test:page"),
                    FnEndpoint::new("page", |inv: &ikigai_core::Invocation<'_>| {
                        assert_eq!(inv.inline_str("as").unwrap(), "text/plain");
                        Ok(
                            Representation::new(ReprType::new("text/plain"), b"page".to_vec())
                                .cacheable(),
                        )
                    })
                    .with_description(
                        ikigai_core::Description::new("page")
                            .verb(Verb::Source)
                            .output("text/plain"),
                    ),
                ),
            ),
            Arc::new(JsonRenderer),
        ));
        let engine = ikigai_engine::Engine::new(terminal(Arc::clone(&kernel)));
        assert_eq!(output(&engine, "cache urn:test:page"), "not cached");
        assert_eq!(output(&engine, "source urn:test:page"), "page");
        assert_eq!(output(&engine, "cache urn:test:page"), "cached");
        let untyped = Request::new(Verb::Source, Iri::parse("urn:test:page").unwrap());
        assert!(!Resolver::is_cached(
            kernel.as_ref(),
            &untyped,
            &Capability::root()
        ));
    }
}
