#![no_std]
//! Stable C ABI for TechnitiumDNSRust DNS app plugins.
//!
//! The host loads a `cdylib` and looks up the versioned entry symbol
//! [`ENTRY_SYMBOL`] (`tdns_app_entry_v1`). The symbol returns a pointer to a
//! [`TdnsAppList`]: a plain C table of [`TdnsApp`] descriptors, each with an
//! ABI version, a size field for forward compatibility, capability bits,
//! metadata strings and optional function pointers.
//!
//! The ABI never passes Rust types across the boundary: only `#[repr(C)]`
//! structs made of integers, pointers and function pointers. The Rust
//! `extern "C"` calling convention on both sides is ABI-compatible with C.
//!
//! # Ownership rules (also enforced by the host)
//!
//! - The host never frees plugin memory; the plugin never frees host memory.
//! - Every pointer is valid only for the duration of the call that carries
//!   it. Neither side may retain a pointer after returning.
//! - The host treats every length and pointer from a plugin as hostile and
//!   bounds-checks it before use.
//! - The plugin treats the request struct as read-only except for the
//!   response buffer contents and its `len` field.
//!
//! Plugin authors normally use the ergonomic [`plugin`] layer instead of the
//! raw types.

extern crate alloc;

pub mod abi;
pub mod plugin;

pub use abi::*;

/// Wrapper that lets a plugin keep its descriptor table in a `static`.
///
/// # Safety
///
/// The wrapped list must only refer to immutable data that lives for the rest
/// of the process (static strings and static descriptor arrays).
#[repr(transparent)]
pub struct Entry(pub TdnsAppList);

// SAFETY: see the type documentation: a plugin's entry table is immutable and
// points at immutable static data, so sharing it across threads is sound. The
// host still validates every field before use.
unsafe impl Sync for Entry {}

/// Wrapper that lets a plugin keep its descriptor array in a `static`.
///
/// # Safety
///
/// Every descriptor must only contain pointers to immutable data with
/// `'static` lifetime.
#[repr(transparent)]
pub struct AppArray<const N: usize>(pub [TdnsApp; N]);

// SAFETY: see the type documentation: descriptors are immutable and point at
// immutable static data. The host validates every field before use.
unsafe impl<const N: usize> Sync for AppArray<N> {}

/// Declare the plugin entry point for one [`plugin::App`] implementation.
///
/// The plugin must be a `cdylib` and the macro must be used once per library:
///
/// ```ignore
/// struct MyApp { /* ... */ }
/// impl tdns_app_abi::plugin::App for MyApp {
///     const NAME: &'static str = "My App";
///     const CLASS_PATH: &'static str = "MyApp.App";
///     fn new(config: &str) -> Result<Self, String> { Ok(Self {}) }
/// }
/// tdns_app_abi::export_app!(MyApp);
/// ```
#[macro_export]
macro_rules! export_app {
    ($app:ty) => {
        static TDNS_APPS: $crate::AppArray<1> =
            $crate::AppArray([$crate::plugin::app_descriptor::<$app>()]);
        static TDNS_ENTRY: $crate::Entry = $crate::Entry($crate::TdnsAppList {
            struct_size: ::core::mem::size_of::<$crate::TdnsAppList>() as u32,
            abi_major: $crate::ABI_MAJOR,
            abi_minor: $crate::ABI_MINOR,
            count: 1,
            apps: &raw const TDNS_APPS.0 as *const $crate::TdnsApp,
        });

        #[unsafe(no_mangle)]
        pub extern "C" fn tdns_app_entry_v1() -> *const $crate::TdnsAppList {
            &raw const TDNS_ENTRY.0
        }
    };
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_consistent() {
        assert_eq!(ABI_MAJOR, 1);
        assert_eq!(CAP_APP_RECORD, 1);
        let list = APP_LIST_MIN_SIZE;
        let app = APP_MIN_SIZE;
        let request = REQUEST_MIN_SIZE;
        assert!(list > 0);
        assert!(app > 0);
        assert!(request > 0);
    }
}
