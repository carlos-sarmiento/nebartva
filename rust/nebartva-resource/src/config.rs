//! The `nebartva` configuration block and durations.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// The default authority timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest accepted authority timeout.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(30);

const TOKEN_MIN: usize = 32;
const TOKEN_MAX: usize = 4096;
/// The largest accepted `ca_file`.
pub const MAX_CA_FILE_BYTES: usize = 1024 * 1024;

/// A duration string that is not one non-negative integer and one
/// unit (`ms`, `s`, `m`, `h`, `d`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurationError;

impl DurationError {
    /// The category name used by the conformance vectors.
    pub const fn category(&self) -> &'static str {
        "duration_invalid"
    }
}

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a duration is one non-negative integer and one unit (ms, s, m, h, d), for example 5s",
        )
    }
}

impl std::error::Error for DurationError {}

/// Parses a duration such as `5s` or `250ms`: `^(0|[1-9][0-9]*)(ms|s|m|h|d)$`,
/// where `d` is 24 hours. Bare numbers, fractions, signs, whitespace,
/// compound values such as `1h30m`, and uppercase units are rejected.
pub fn parse_duration(text: &str) -> Result<Duration, DurationError> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = text.split_at(digits);
    if number.is_empty() || (number.len() > 1 && number.starts_with('0')) {
        return Err(DurationError);
    }
    let factor: u64 = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return Err(DurationError),
    };
    let count: u64 = number.parse().map_err(|_| DurationError)?;
    count
        .checked_mul(factor)
        .map(Duration::from_millis)
        .ok_or(DurationError)
}

/// A secret token. Its `Debug` output is redacted and it has no `Display`
/// or `Serialize`; read it only with [`SecretToken::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretToken(String);

impl SecretToken {
    /// The token value. Never log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// An invalid configuration block (`config_invalid`). The message names the
/// offending key and never contains a token value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError(String);

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// The category name used by the conformance vectors.
    pub const fn category(&self) -> &'static str {
        "config_invalid"
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid nebartva configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// The validated `nebartva` block.
///
/// Decode it from a mapping with [`ResourceConfig::from_value`], or embed it
/// in a larger serde model: its `Deserialize` implementation applies every
/// rule, reads token files once, and fails with the same messages.
///
/// ```yaml
/// nebartva:
///   authority_url: https://nebartva.example.test
///   service_id: example
///   service_token_file: /run/secrets/nebartva-service-token
///   validation_token_file: /run/secrets/nebartva-validation-token
///   timeout: 5s
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ResourceConfig {
    authority_url: String,
    service_id: String,
    service_token: SecretToken,
    validation_token: SecretToken,
    timeout: Duration,
    ca_file: Option<PathBuf>,
    ca_pem: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    authority_url: String,
    service_id: String,
    service_token: Option<String>,
    service_token_file: Option<PathBuf>,
    validation_token: Option<String>,
    validation_token_file: Option<PathBuf>,
    timeout: Option<String>,
    ca_file: Option<PathBuf>,
}

impl ResourceConfig {
    /// Builds a configuration from already-loaded values, applying every rule.
    pub fn new(
        authority_url: &str,
        service_id: &str,
        service_token: &str,
        validation_token: &str,
        timeout: Duration,
    ) -> Result<Self, ConfigError> {
        validate_authority_url(authority_url)?;
        validate_service_id(service_id)?;
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(ConfigError::new("timeout must be above 0s and at most 30s"));
        }
        Ok(Self {
            authority_url: authority_url.to_owned(),
            service_id: service_id.to_owned(),
            service_token: token("service_token", service_token)?,
            validation_token: token("validation_token", validation_token)?,
            timeout,
            ca_file: None,
            ca_pem: None,
        })
    }

    /// Adds `ca_file`: extra root certificates (PEM) for the authority, added
    /// to the default roots, read here once. The file is an absolute path to
    /// a regular, non-empty file of at most 1 MiB holding at least one
    /// `CERTIFICATE` block, each of which must decode.
    pub fn with_ca_file(mut self, path: &Path) -> Result<Self, ConfigError> {
        self.ca_pem = Some(read_ca_file(path)?);
        self.ca_file = Some(path.to_owned());
        Ok(self)
    }

    /// Decodes and validates the block from a decoded mapping (the value of
    /// the `nebartva` key). Token files are read here, once.
    pub fn from_value(value: Value) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            serde_json::from_value(value).map_err(|error| ConfigError::new(error.to_string()))?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let service_token = select_token(
            "service_token",
            raw.service_token.as_deref(),
            raw.service_token_file.as_deref(),
        )?;
        let validation_token = select_token(
            "validation_token",
            raw.validation_token.as_deref(),
            raw.validation_token_file.as_deref(),
        )?;
        let timeout = match raw.timeout.as_deref() {
            None => DEFAULT_TIMEOUT,
            Some(text) => parse_duration(text)
                .map_err(|error| ConfigError::new(format!("timeout: {error}")))?,
        };
        let config = Self::new(
            &raw.authority_url,
            &raw.service_id,
            &service_token,
            &validation_token,
            timeout,
        )?;
        match raw.ca_file.as_deref() {
            None => Ok(config),
            Some(path) => config.with_ca_file(path),
        }
    }

    /// The authority base URL exactly as configured.
    pub fn authority_url(&self) -> &str {
        &self.authority_url
    }

    /// The registered service ID.
    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    /// The token that authenticates this service's calls to the authority.
    pub fn service_token(&self) -> &SecretToken {
        &self.service_token
    }

    /// The token the authority presents on grant callbacks.
    pub fn validation_token(&self) -> &SecretToken {
        &self.validation_token
    }

    /// The total deadline of one authority call.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The `ca_file` path, when set.
    pub fn ca_file(&self) -> Option<&Path> {
        self.ca_file.as_deref()
    }

    /// The `ca_file` PEM text read at load, when set.
    pub fn ca_pem(&self) -> Option<&str> {
        self.ca_pem.as_deref()
    }

    /// The full URL of an authority endpoint such as `/v1/request-authorize`:
    /// the base URL with one trailing `/` removed, then the endpoint.
    pub fn endpoint(&self, path: &str) -> String {
        let base = self
            .authority_url
            .strip_suffix('/')
            .unwrap_or(&self.authority_url);
        format!("{base}{path}")
    }
}

impl fmt::Debug for ResourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceConfig")
            .field("authority_url", &self.authority_url)
            .field("service_id", &self.service_id)
            .field("service_token", &self.service_token)
            .field("validation_token", &self.validation_token)
            .field("timeout", &self.timeout)
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

impl<'de> Deserialize<'de> for ResourceConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawConfig::deserialize(deserializer)?;
        Self::from_raw(raw).map_err(serde::de::Error::custom)
    }
}

fn validate_service_id(value: &str) -> Result<(), ConfigError> {
    if crate::grammar::is_name(value) {
        Ok(())
    } else {
        Err(ConfigError::new(
            "service_id must match [a-z0-9][a-z0-9_-]{0,63}",
        ))
    }
}

fn validate_authority_url(value: &str) -> Result<(), ConfigError> {
    let invalid = || {
        ConfigError::new(
            "authority_url must be an https URL with a host and no credentials, query, or fragment",
        )
    };
    let rest = value.strip_prefix("https://").ok_or_else(invalid)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || value.contains(['?', '#']) {
        return Err(invalid());
    }
    let url = url::Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

fn token(name: &str, value: &str) -> Result<SecretToken, ConfigError> {
    if (TOKEN_MIN..=TOKEN_MAX).contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        Ok(SecretToken(value.to_owned()))
    } else {
        Err(ConfigError::new(format!(
            "{name} must be 32 to 4096 visible ASCII characters"
        )))
    }
}

fn select_token(
    name: &str,
    inline: Option<&str>,
    file: Option<&Path>,
) -> Result<String, ConfigError> {
    match (inline, file) {
        (Some(value), None) => Ok(value.to_owned()),
        (None, Some(path)) => read_token_file(name, path),
        (Some(_), Some(_)) => Err(ConfigError::new(format!(
            "set exactly one of {name} and {name}_file"
        ))),
        (None, None) => Err(ConfigError::new(format!(
            "{name} or {name}_file is required"
        ))),
    }
}

/// Reads and checks `ca_file`; see [`ResourceConfig::with_ca_file`].
fn read_ca_file(path: &Path) -> Result<String, ConfigError> {
    use base64::Engine as _;
    let fail = |what: &str| ConfigError::new(format!("ca_file {}: {what}", path.display()));
    if !path.is_absolute() {
        return Err(fail("must be an absolute path"));
    }
    let metadata = std::fs::metadata(path).map_err(|_| fail("cannot be read"))?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(fail("must be a regular, non-empty file"));
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_CA_FILE_BYTES as u64 + 1)
                .read_to_end(&mut data)
                .map(|_| ())
        })
        .map_err(|_| fail("cannot be read"))?;
    if data.len() > MAX_CA_FILE_BYTES {
        return Err(fail("is over 1 MiB"));
    }
    let text = String::from_utf8(data).map_err(|_| fail("must hold PEM CERTIFICATE blocks"))?;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut rest = text.as_str();
    let mut blocks = 0;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let after = after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .ok_or_else(|| fail("must hold PEM CERTIFICATE blocks"))?;
        let end = after
            .find(END)
            .ok_or_else(|| fail("must hold PEM CERTIFICATE blocks"))?;
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| fail("must hold PEM CERTIFICATE blocks"))?;
        if !is_certificate(&der) {
            return Err(fail("must hold PEM CERTIFICATE blocks"));
        }
        blocks += 1;
        rest = &after[end + END.len()..];
    }
    if blocks == 0 {
        return Err(fail("must hold PEM CERTIFICATE blocks"));
    }
    Ok(text)
}

/// One DER element: its tag and contents, and the bytes after it.
fn der_element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let length = bytes
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, after) = rest.split_at(length);
    Some((tag, contents, after))
}

/// Whether `der` has the shape of an X.509 certificate: one SEQUENCE holding
/// exactly a TBSCertificate SEQUENCE, an AlgorithmIdentifier SEQUENCE, and a
/// signature BIT STRING.
fn is_certificate(der: &[u8]) -> bool {
    let Some((0x30, contents, [])) = der_element(der) else {
        return false;
    };
    let Some((0x30, tbs, rest)) = der_element(contents) else {
        return false;
    };
    let Some((0x30, _, rest)) = der_element(rest) else {
        return false;
    };
    matches!(der_element(rest), Some((0x03, _, []))) && der_element(tbs).is_some()
}

/// Reads a token file: an absolute path to a regular, non-empty file. One
/// trailing LF or CRLF is removed and nothing else is trimmed. No owner or
/// mode policy applies, because containers run as arbitrary UIDs.
fn read_token_file(name: &str, path: &Path) -> Result<String, ConfigError> {
    let fail = |what: &str| ConfigError::new(format!("{name}_file {}: {what}", path.display()));
    if !path.is_absolute() {
        return Err(fail("must be an absolute path"));
    }
    let metadata = std::fs::metadata(path).map_err(|_| fail("cannot be read"))?;
    if !metadata.is_file() {
        return Err(fail("must be a regular file"));
    }
    if metadata.len() == 0 {
        return Err(fail("is empty"));
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take((TOKEN_MAX + 3) as u64)
                .read_to_end(&mut data)
                .map(|_| ())
        })
        .map_err(|_| fail("cannot be read"))?;
    let text = String::from_utf8(data).map_err(|_| fail("is not a valid token"))?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    if text.is_empty() {
        return Err(fail("is empty"));
    }
    Ok(text.to_owned())
}
