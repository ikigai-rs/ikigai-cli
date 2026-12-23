use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Send `raw` and read to EOF.
pub async fn send(addr: SocketAddr, raw: &[u8]) -> String {
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// A response split into its head lines and its body.
pub fn split(resp: &str) -> (Vec<&str>, &str) {
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((resp, ""));
    (head.split("\r\n").collect(), body)
}

/// Every value of the header `name` (case-insensitive) in `resp`.
pub fn headers<'a>(resp: &'a str, name: &str) -> Vec<&'a str> {
    split(resp)
        .0
        .into_iter()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect()
}

/// The one value of the header `name`, or `None`; panics when it appears twice.
pub fn header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    let all = headers(resp, name);
    assert!(
        all.len() <= 1,
        "`{name}` appears {} times: {resp}",
        all.len()
    );
    all.first().copied()
}
