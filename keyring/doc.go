// Package keyring provides a separately versioned, standard-library-only
// managed keyring for Posta public identities, supporting one-time migration
// from legacy immutable PinStore directories, dual-signed key rotations with
// operator confirmation, bounded recipient grace windows, pre-cutoff sender
// verification tracking, immediate revocation blocking with out-of-band
// re-pinning, trust freshness checks, retained public history, and an external
// rollback-detection checkpoint.
//
// Legacy PinStore semantics in package posta remain completely untouched; this
// package never overwrites legacy pin files or opens a legacy PinStore
// directory as a managed keyring.
package keyring
