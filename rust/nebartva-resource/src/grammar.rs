//! Identifier grammars shared with the authority.

/// `[a-z0-9][a-z0-9_-]{0,63}`: service, agent, and runtime IDs.
pub(crate) fn is_name(value: &str) -> bool {
    lower_word(value, 64, true)
}

/// A registered agent ID, or an issuer ID
/// `[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9-]{1,64}`.
pub(crate) fn is_agent_id(value: &str) -> bool {
    match value.split_once('.') {
        None => is_name(value),
        Some((prefix, suffix)) => {
            lower_word(prefix, 63, true)
                && !suffix.is_empty()
                && suffix.len() <= 64
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }
    }
}

fn lower_word(value: &str, max: usize, underscore: bool) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|&byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'-'
                || (underscore && byte == b'_')
        })
}

/// The authority's grammar,
/// `[a-z][a-z0-9]{0,31}(-subagent)?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}`:
/// request-channel provenance such as `ikat:<uuid>`.
pub(crate) fn is_request_channel(value: &str) -> bool {
    let Some((source, key)) = value.split_once(':') else {
        return false;
    };
    let source = source.strip_suffix("-subagent").unwrap_or(source);
    let source_ok = !source.is_empty()
        && source.len() <= 32
        && source.as_bytes()[0].is_ascii_lowercase()
        && source
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let key_ok = !key.is_empty()
        && key.len() <= 128
        && key.as_bytes()[0].is_ascii_alphanumeric()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    source_ok && key_ok
}

/// A short machine-readable denial reason worth echoing to the agent.
pub(crate) fn is_reason(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The canonical unpadded base64url encoding of 32 bytes: 43 characters
/// whose last one carries no stray low bits.
pub(crate) fn is_digest(value: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes = value.as_bytes();
    bytes.len() == 43
        && bytes.iter().all(|byte| ALPHABET.contains(byte))
        && ALPHABET
            .iter()
            .position(|byte| *byte == bytes[42])
            .is_some_and(|index| index % 4 == 0)
}

/// An HTTP method the authority binds: 1 to 16 ASCII capital letters.
pub(crate) fn is_method(value: &str) -> bool {
    (1..=16).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_uppercase())
}

/// A request target the authority binds: 1 to 4096 visible ASCII
/// characters, starting with `/`, without `#`, and with every `%` followed
/// by two hex digits.
pub(crate) fn is_path_query(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(1..=4096).contains(&bytes.len())
        || bytes[0] != b'/'
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() && *byte != b'#')
    {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        *byte != b'%'
            || (index + 2 < bytes.len()
                && bytes[index + 1].is_ascii_hexdigit()
                && bytes[index + 2].is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_channels() {
        assert!(is_request_channel(
            "ikat:7d2c4e0a-0000-4000-8000-000000000001"
        ));
        assert!(is_request_channel("ikat-subagent:abc"));
        assert!(!is_request_channel("ikat 7d2c"));
        assert!(!is_request_channel("ikat:"));
        assert!(!is_request_channel("Ikat:x"));
        assert!(!is_request_channel(":x"));
    }

    #[test]
    fn digests() {
        assert!(is_digest("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"));
        assert!(!is_digest("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU="));
        assert!(!is_digest("fK98-X0W63NTPYgVjjKs60IeBYMAItRki9OcjohSdyl"));
        assert!(is_digest("fK98-X0W63NTPYgVjjKs60IeBYMAItRki9OcjohSdyk"));
    }

    #[test]
    fn bindings() {
        assert!(is_method("GET") && !is_method("get") && !is_method("M-SEARCH"));
        assert!(is_path_query("/a%20b?x=%2B") && !is_path_query("/a%2") && !is_path_query("a"));
        assert!(!is_path_query("/a b") && !is_path_query("/a#b"));
    }
}
