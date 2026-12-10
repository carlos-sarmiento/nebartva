module github.com/carlos-sarmiento/nebartva/go/nebartvaresource

go 1.25.0

// v0.1.x shipped UnverifiedBodyDigest, which read the body digest out of an
// unverified attestation, and predates the amended conformance vectors. The
// shared resource package line starts at v0.2.0.
retract [v0.1.0, v0.1.1]
