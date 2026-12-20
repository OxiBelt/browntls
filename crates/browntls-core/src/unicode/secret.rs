//! Heap owners for text that may contain a credential.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{Ordering, compiler_fence};

use browntls_crypto::zeroize::Zeroize;

pub(crate) struct SecretString(String);

impl SecretString {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(String::with_capacity(capacity))
    }

    pub(crate) fn into_string(mut self) -> String {
        core::mem::take(&mut self.0)
    }
}

impl Deref for SecretString {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SecretString {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // into_bytes transfers the allocation; Vec's Zeroize wipes its
        // entire capacity, including bytes past the current string length.
        core::mem::take(&mut self.0).into_bytes().zeroize();
    }
}

pub(crate) struct SecretChars(Vec<char>);

impl SecretChars {
    pub(crate) fn from_str(value: &str) -> Self {
        let mut chars = Self(Vec::with_capacity(value.chars().count()));
        chars.0.extend(value.chars());
        chars
    }
}

impl Deref for SecretChars {
    type Target = Vec<char>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SecretChars {
    fn drop(&mut self) {
        self.0.fill('\0');
        core::hint::black_box(&self.0);
        compiler_fence(Ordering::SeqCst);
    }
}
