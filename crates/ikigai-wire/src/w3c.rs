//! A caller's **W3C Trace Context** (`traceparent`), parsed strictly.
//!
//! [`W3cContext`] is the 128-bit trace id, the 64-bit parent id and the `sampled` flag of a
//! W3C `traceparent` value (Trace Context Level 1, section 3.2). It travels BESIDE the
//! internal [`TraceContext`](crate::TraceContext), never inside it: the internal `u64` ids keep
//! their meaning, and a W3C id is never truncated to one or widened from one (the door
//! tracing design, `docs/design/door-tracing.md` in ikigai-gonk, section 1, option B).
//!
//! This step adds the type and its parser only. Nothing here crosses the wire yet, and the
//! type has no serde form until a protocol version carries it.
//!
//! The parser is ours rather than OpenTelemetry's `TraceContextPropagator`, which trims
//! whitespace, accepts short ids and a leading `+`, and cannot see a repeated header. It
//! follows the design's section 6, and nothing else:
//!
//! - A value longer than [`TRACEPARENT_MAX_LEN`] (256) bytes is no context; the rest is not
//!   read.
//! - The version is 2 lowercase hex digits, and `ff` is invalid. For `00` the value is exactly
//!   55 characters, `00-{32 hex}-{16 hex}-{2 hex}`. For a higher version the first 55
//!   characters have that shape and are followed by nothing or by `-`.
//! - Hex is lowercase only, each field exactly its width, with no sign, no surrounding
//!   whitespace and no other separator. An all-zero trace id or parent id is invalid.
//! - Of the flags only bit 0 (`sampled`) is read. The others are ignored, and
//!   [`W3cContext::format`] never echoes them.
//! - More than one value (a repeated header) is invalid: [`W3cContext::parse_header`].
//!
//! Any invalid value is **no context**, never an error: both parsers return `None`, and a
//! caller serves the request exactly as if the value were absent.
//!
//! A **value** is an HTTP field value with its optional whitespace (OWS: SP and HTAB) already
//! removed from both ends, which RFC 9110 section 5.5 says is not part of the value. hyper
//! strips it before the door sees the header; a face whose HTTP stack does not must strip it
//! before calling either parser. The `whitespace/*` vector cases describe the value after that
//! step, so a space or tab left at either end is still invalid here.
//!
//! The cases are the shared fixture `tests/vectors/traceparent.json`, which every face copies
//! verbatim and `vector-drift` pins.

use std::fmt;

/// The longest `traceparent` value read, in bytes. A longer one is no context.
pub const TRACEPARENT_MAX_LEN: usize = 256;

/// The length of a version `00` value, and of the shape every version starts with.
const BASE_LEN: usize = 55;

/// The one version this crate writes, and the only one whose length is fixed.
const VERSION_00: u8 = 0x00;

/// The version the specification reserves as invalid.
const VERSION_INVALID: u8 = 0xff;

/// Bit 0 of the flags.
const FLAG_SAMPLED: u8 = 0x01;

/// A caller's W3C trace context: what a valid `traceparent` carries that this crate reads.
///
/// Both ids are non-zero; [`W3cContext::new`] and the parsers refuse an all-zero one, so a
/// value of this type always formats as a valid `traceparent`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct W3cContext {
    trace_id: [u8; 16],
    parent_id: [u8; 8],
    sampled: bool,
}

impl W3cContext {
    /// A context from its parts, or `None` if either id is all zero (W3C's invalid ids).
    pub fn new(trace_id: [u8; 16], parent_id: [u8; 8], sampled: bool) -> Option<Self> {
        if trace_id == [0; 16] || parent_id == [0; 8] {
            return None;
        }
        Some(Self {
            trace_id,
            parent_id,
            sampled,
        })
    }

    /// The 128-bit trace id, byte for byte as the caller sent it (big-endian, as written).
    pub fn trace_id(&self) -> [u8; 16] {
        self.trace_id
    }

    /// The caller's 64-bit span id, the parent of whatever span is recorded for this call.
    pub fn parent_id(&self) -> [u8; 8] {
        self.parent_id
    }

    /// Flags bit 0: whether the caller recorded its own span.
    pub fn sampled(&self) -> bool {
        self.sampled
    }

    /// Parses ONE `traceparent` value strictly (see the [module docs](self)), or `None` if it
    /// is invalid. Takes the value as text or as the raw bytes of a header value.
    ///
    /// The value is an HTTP field value with OWS (SP and HTAB) already removed from both ends
    /// (RFC 9110 section 5.5); a caller whose HTTP stack does not strip it must do so first.
    /// The `whitespace/*` vector cases describe the value after that step.
    ///
    /// ```
    /// use ikigai_wire::W3cContext;
    ///
    /// let value = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    /// let context = W3cContext::parse(value).unwrap();
    /// assert!(context.sampled());
    /// assert_eq!(context.format(), value);
    ///
    /// assert_eq!(W3cContext::parse(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), None);
    /// assert_eq!(W3cContext::parse("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"), None);
    /// ```
    pub fn parse(value: impl AsRef<[u8]>) -> Option<Self> {
        let value = value.as_ref();
        if value.len() > TRACEPARENT_MAX_LEN || value.len() < BASE_LEN {
            return None;
        }
        let version = hex_byte(&value[0..2])?;
        match version {
            VERSION_INVALID => return None,
            VERSION_00 if value.len() != BASE_LEN => return None,
            // A higher version may append fields, each after a `-`.
            _ if value.len() > BASE_LEN && value[BASE_LEN] != b'-' => return None,
            _ => {}
        }
        if value[2] != b'-' || value[35] != b'-' || value[52] != b'-' {
            return None;
        }
        let trace_id = hex_array::<16>(&value[3..35])?;
        let parent_id = hex_array::<8>(&value[36..52])?;
        let flags = hex_byte(&value[53..55])?;
        Self::new(trace_id, parent_id, flags & FLAG_SAMPLED != 0)
    }

    /// Parses the `traceparent` values a request carried, one per header line: valid only if
    /// there is EXACTLY one and it parses. None, or more than one (even identical copies), is
    /// no context.
    ///
    /// Each value is an HTTP field value with OWS (SP and HTAB) already removed from both ends
    /// (RFC 9110 section 5.5); a caller whose HTTP stack does not strip it must do so first.
    /// The `whitespace/*` vector cases describe the value after that step.
    ///
    /// ```
    /// use ikigai_wire::W3cContext;
    ///
    /// let value = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    /// assert!(W3cContext::parse_header([value]).is_some());
    /// assert_eq!(W3cContext::parse_header([value, value]), None);
    /// assert_eq!(W3cContext::parse_header(Vec::<&str>::new()), None);
    /// ```
    pub fn parse_header<I, V>(values: I) -> Option<Self>
    where
        I: IntoIterator<Item = V>,
        V: AsRef<[u8]>,
    {
        let mut values = values.into_iter();
        let only = values.next()?;
        if values.next().is_some() {
            return None;
        }
        Self::parse(only)
    }

    /// The context as a version `00` `traceparent` value: lowercase hex, and flags `01` or
    /// `00` (only `sampled`; no other bit is ever echoed).
    pub fn format(&self) -> String {
        let mut out = String::with_capacity(BASE_LEN);
        out.push_str("00-");
        push_hex(&mut out, &self.trace_id);
        out.push('-');
        push_hex(&mut out, &self.parent_id);
        out.push_str(if self.sampled { "-01" } else { "-00" });
        out
    }
}

impl fmt::Display for W3cContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format())
    }
}

/// One lowercase hex digit's value, or `None` for anything else (uppercase included).
fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// Two lowercase hex digits as a byte.
fn hex_byte(pair: &[u8]) -> Option<u8> {
    Some(nibble(pair[0])? << 4 | nibble(pair[1])?)
}

/// Exactly `2 * N` lowercase hex digits as `N` bytes.
fn hex_array<const N: usize>(digits: &[u8]) -> Option<[u8; N]> {
    let (pairs, rest) = digits.as_chunks::<2>();
    debug_assert!(pairs.len() == N && rest.is_empty());
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(pairs) {
        *byte = hex_byte(pair)?;
    }
    Some(out)
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn new_refuses_all_zero_ids() {
        assert_eq!(W3cContext::new([0; 16], [1; 8], true), None);
        assert_eq!(W3cContext::new([1; 16], [0; 8], true), None);
        assert!(W3cContext::new([1; 16], [1; 8], false).is_some());
    }

    #[test]
    fn ids_are_the_bytes_as_written() {
        let context = W3cContext::parse(VALID).unwrap();
        assert_eq!(
            context.trace_id(),
            [
                0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
                0x47, 0x36
            ]
        );
        assert_eq!(
            context.parent_id(),
            [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]
        );
        assert_eq!(context.to_string(), VALID);
    }

    #[test]
    fn non_ascii_never_panics() {
        // A multi-byte character straddling a field boundary must be refused, not sliced.
        let mut value = VALID.to_owned();
        value.replace_range(34..35, "é");
        assert_eq!(value.len(), 56);
        assert_eq!(W3cContext::parse(&value), None);
        let mut value = VALID.to_owned();
        value.replace_range(1..2, "é");
        assert_eq!(W3cContext::parse(&value), None);
    }
}
