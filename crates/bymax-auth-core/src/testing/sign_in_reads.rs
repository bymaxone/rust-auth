//! The failures a test can arm against the two reads that name the sign-in of an exchanged refresh
//! token.
//!
//! Layer: a test double of the session store, beside the other in-memory stores.

use std::sync::Mutex;

use bymax_auth_types::AuthError;

use super::{InMemoryStores, lock, take_armed};

/// How many of each read are left to fail.
#[derive(Debug, Default)]
pub(super) struct Failures {
    consumed: Mutex<usize>,
    family_owner: Mutex<usize>,
}

impl Failures {
    /// Consume one armed failure of the consumed-token read.
    pub(super) fn take_consumed(&self) -> Result<(), AuthError> {
        take_armed(&self.consumed, "forced consumed-token read failure")
    }

    /// Consume one armed failure of the family-owner read.
    pub(super) fn take_family_owner(&self) -> Result<(), AuthError> {
        take_armed(&self.family_owner, "forced family owner read failure")
    }
}

impl InMemoryStores {
    /// Make the next `count` `find_consumed_family` calls fail with a backend error.
    pub fn fail_next_consumed_family_reads(&self, count: usize) {
        *lock(&self.sign_in_reads.consumed) = count;
    }

    /// Make the next `count` `find_family_owner` calls fail with a backend error: the read of a
    /// family's members and of their records.
    pub fn fail_next_family_owner_reads(&self, count: usize) {
        *lock(&self.sign_in_reads.family_owner) = count;
    }
}
