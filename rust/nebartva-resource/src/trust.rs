//! The pinned root set the authority transport trusts.

/// The date of the pinned Mozilla CA bundle snapshot (curl's
/// `cacert-<date>.pem`).
pub const TRUST_ROOTS_VERSION: &str = "2026-11-05";

/// The pinned Mozilla CA bundle, byte for byte as published. The authority
/// transport trusts these roots and nothing from the platform's store;
/// `ca_file` adds to them.
pub const TRUST_ROOTS_PEM: &str = include_str!("mozilla_roots.pem");
