use http::HeaderMap;

pub const TRACEPARENT: &str = "traceparent";
pub const TRACESTATE: &str = "tracestate";

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TraceContextError {
    #[error("invalid traceparent header")]
    InvalidTraceparent,
    #[error("invalid tracestate header")]
    InvalidTracestate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceContext {
    traceparent: String,
    tracestate: Option<String>,
}

impl TraceContext {
    pub fn new(
        traceparent: impl Into<String>,
        tracestate: Option<impl Into<String>>,
    ) -> Result<Self, TraceContextError> {
        let traceparent = traceparent.into();
        if !valid_traceparent(&traceparent) {
            return Err(TraceContextError::InvalidTraceparent);
        }
        // Version 00 defines the sampled and random-trace-id bits. Preserve
        // those while clearing flags this implementation does not understand.
        let flags = u8::from_str_radix(&traceparent[53..55], 16)
            .map_err(|_| TraceContextError::InvalidTraceparent)?
            & 0x03;
        let traceparent = format!("{}{flags:02x}", &traceparent[..53]);
        let tracestate = match tracestate {
            Some(value) => {
                let value = value.into();
                if !valid_tracestate(&value) {
                    return Err(TraceContextError::InvalidTracestate);
                }
                Some(value)
            }
            None => None,
        };
        Ok(Self {
            traceparent,
            tracestate,
        })
    }

    pub fn from_headers(headers: &HeaderMap) -> Option<Result<Self, TraceContextError>> {
        let traceparent_values = headers.get_all(TRACEPARENT);
        let mut traceparent_values = traceparent_values.iter();
        let traceparent = traceparent_values.next()?;
        if traceparent_values.next().is_some() {
            return Some(Err(TraceContextError::InvalidTraceparent));
        }
        let traceparent = match traceparent.to_str() {
            Ok(value) => value,
            Err(_) => return Some(Err(TraceContextError::InvalidTraceparent)),
        };
        let context = match Self::new(traceparent, Option::<String>::None) {
            Ok(context) => context,
            Err(error) => return Some(Err(error)),
        };

        // W3C Trace Context requires a valid traceparent to remain usable when
        // tracestate is malformed. Drop only the optional state in that case.
        let tracestate = (|| {
            let tracestate_values = headers.get_all(TRACESTATE);
            let mut combined = String::new();
            let mut has_value = false;
            for value in tracestate_values.iter() {
                let value = value
                    .to_str()
                    .map_err(|_| TraceContextError::InvalidTracestate)?;
                let separator_len = usize::from(has_value);
                if combined
                    .len()
                    .saturating_add(separator_len)
                    .saturating_add(value.len())
                    > 512
                {
                    return Err(TraceContextError::InvalidTracestate);
                }
                if has_value {
                    combined.push(',');
                }
                combined.push_str(value);
                has_value = true;
            }
            if has_value && !valid_tracestate(&combined) {
                return Err(TraceContextError::InvalidTracestate);
            }
            Ok(has_value.then_some(combined))
        })()
        .ok()
        .flatten();

        Some(Ok(Self {
            traceparent: context.traceparent,
            tracestate,
        }))
    }

    pub fn traceparent(&self) -> &str {
        &self.traceparent
    }

    pub fn tracestate(&self) -> Option<&str> {
        self.tracestate.as_deref()
    }

    pub fn insert_headers(&self, headers: &mut HeaderMap) {
        if let Ok(value) = self.traceparent.parse() {
            headers.insert(TRACEPARENT, value);
        }
        if let Some(tracestate) = &self.tracestate
            && let Ok(value) = tracestate.parse()
        {
            headers.insert(TRACESTATE, value);
        }
    }
}

fn valid_traceparent(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 55
        || &bytes[..2] != b"00"
        || bytes[2] != b'-'
        || bytes[35] != b'-'
        || bytes[52] != b'-'
    {
        return false;
    }
    let trace_id = &bytes[3..35];
    let parent_id = &bytes[36..52];
    let flags = &bytes[53..55];
    trace_id.iter().all(is_lower_hex)
        && trace_id.iter().any(|byte| *byte != b'0')
        && parent_id.iter().all(is_lower_hex)
        && parent_id.iter().any(|byte| *byte != b'0')
        && flags.iter().all(is_lower_hex)
}

fn is_lower_hex(byte: &u8) -> bool {
    matches!(*byte, b'0'..=b'9' | b'a'..=b'f')
}

fn valid_tracestate(value: &str) -> bool {
    if value.len() > 512 {
        return false;
    }

    let mut keys = Vec::new();
    let mut member_count = 0;
    for member in value
        .split(',')
        .map(|member| member.trim_matches([' ', '\t']))
    {
        member_count += 1;
        if member_count > 32 {
            return false;
        }
        if member.is_empty() {
            return false;
        }
        let Some((key, member_value)) = member.split_once('=') else {
            return false;
        };
        if !valid_tracestate_key(key)
            || member_value.is_empty()
            || member_value.len() > 256
            || member_value.ends_with(' ')
            || member_value
                .bytes()
                .any(|byte| !(0x20..=0x7e).contains(&byte) || byte == b'=')
            || keys.contains(&key)
        {
            return false;
        }
        keys.push(key);
    }
    true
}

fn valid_tracestate_key(key: &str) -> bool {
    fn valid_identifier(value: &str, max_len: usize, allow_digit_start: bool) -> bool {
        let bytes = value.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= max_len
            && (bytes[0].is_ascii_lowercase() || (allow_digit_start && bytes[0].is_ascii_digit()))
            && bytes[1..].iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(*byte, b'_' | b'-' | b'*' | b'/')
            })
    }

    match key.split_once('@') {
        Some((tenant, system)) => {
            !system.contains('@')
                && valid_identifier(tenant, 241, true)
                && valid_identifier(system, 14, false)
        }
        None => valid_identifier(key, 256, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn extracts_and_round_trips_valid_context() {
        let mut headers = HeaderMap::new();
        headers.insert(
            TRACEPARENT,
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        headers.insert(TRACESTATE, HeaderValue::from_static("vendor=opaque"));
        let context = TraceContext::from_headers(&headers)
            .unwrap_or_else(|| panic!("header present"))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            context.traceparent(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );
        assert_eq!(context.tracestate(), Some("vendor=opaque"));
        let mut output = HeaderMap::new();
        context.insert_headers(&mut output);
        assert_eq!(output.get(TRACEPARENT), headers.get(TRACEPARENT));
        assert_eq!(output.get(TRACESTATE), headers.get(TRACESTATE));
    }

    #[test]
    fn rejects_malformed_context() {
        assert!(matches!(
            TraceContext::new("bad", Option::<String>::None),
            Err(TraceContextError::InvalidTraceparent)
        ));
        assert!(matches!(
            TraceContext::new(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                Some("bad\x01value"),
            ),
            Err(TraceContextError::InvalidTracestate)
        ));
    }
}
