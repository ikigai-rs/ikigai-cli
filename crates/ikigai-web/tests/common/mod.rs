//! What the socket-level tests of this crate share: start a door on an ephemeral port, send
//! raw bytes, and read the whole answer.
#![allow(dead_code)] // each test binary uses its own subset

use ikigai_core::Kernel;
use ikigai_web::{CapFn, EdgeConfig};
use std::net::SocketAddr;
use std::sync::Arc;

mod wire;
pub use wire::*;

/// Serve `kernel` under `config` and `cap_fn`; the address it answers on. The listener is
/// bound here, port 0, and handed to the server, so no port is picked and released.
pub async fn start(kernel: Arc<Kernel>, config: EdgeConfig, cap_fn: CapFn) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = ikigai_web::serve_with_listener(kernel, cap_fn, listener, config).await;
    });
    addr
}
