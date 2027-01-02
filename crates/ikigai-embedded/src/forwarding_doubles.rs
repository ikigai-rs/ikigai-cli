//! Test doubles for the wrappers that must pass on what their inner space or endpoint
//! could not list or describe (ledger #5550).

use ikigai_core::{
    DescribeOutcome, Description, Endpoint, Error, Invocation, Representation, Result, Unresolved,
    UnresolvedReason,
};

/// A mounted door whose peer timed out: it has no contract to give, and a peer checks
/// its arguments.
pub(crate) struct UnresolvedDoor;

#[async_trait::async_trait]
impl Endpoint for UnresolvedDoor {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Err(Error::Unavailable("the peer timed out".into()))
    }

    fn name(&self) -> &str {
        "unresolved-door"
    }

    fn describe(&self) -> Description {
        Description::new("unresolved-door")
    }

    fn describe_outcome(&self) -> DescribeOutcome {
        DescribeOutcome::Unresolved(Unresolved::new(UnresolvedReason::Timeout))
    }

    fn checks_arguments_remotely(&self) -> bool {
        true
    }
}

/// `wrapped` holds an [`UnresolvedDoor`]: it must stay unresolved, and still say a peer
/// checks the request.
pub(crate) fn assert_outcome_forwarded(wrapped: &dyn Endpoint) {
    assert_eq!(
        wrapped.describe_outcome(),
        UnresolvedDoor.describe_outcome(),
        "a wrapper must pass on an inner door's unresolved description"
    );
    assert!(
        wrapped.checks_arguments_remotely(),
        "a wrapper must pass on that a peer checks the request"
    );
}
