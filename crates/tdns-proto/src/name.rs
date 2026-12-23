//! Helpers for DNS names.

use crate::dns::Name;

/// Extension methods for [`Name`].
pub trait NameExt {
    /// Lower-cased form of the name, suitable for case-insensitive keys.
    fn canonical(&self) -> Name;

    /// Returns true when `self` is equal to or below `zone`.
    fn is_subdomain_of(&self, zone: &Name) -> bool;

    /// The parent name, or `None` at the root.
    fn parent_name(&self) -> Option<Name>;
}

impl NameExt for Name {
    fn canonical(&self) -> Name {
        // Fast path: names from the wire and from zone files are almost
        // always already lowercase, and `Name` is inline for short names, so
        // the clone is a memcpy with no heap allocation.
        if self
            .iter()
            .all(|label| !label.iter().any(u8::is_ascii_uppercase))
        {
            return self.clone();
        }
        Name::from_labels(self.iter().map(|label| label.to_ascii_lowercase()))
            .unwrap_or_else(|_| self.clone())
    }

    fn is_subdomain_of(&self, zone: &Name) -> bool {
        // hickory compares the trailing labels case-insensitively without
        // allocating (the previous implementation collected both names into
        // `Vec`s on every call).
        zone.zone_of(self)
    }

    fn parent_name(&self) -> Option<Name> {
        (!self.is_root()).then(|| self.base_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn canonicalizes_case() {
        assert_eq!(name("ExAmPle.CoM.").canonical(), name("example.com."));
    }

    #[test]
    fn subdomain_checks() {
        assert!(name("a.b.example.com.").is_subdomain_of(&name("example.com.")));
        assert!(name("example.com.").is_subdomain_of(&name("example.com.")));
        assert!(!name("notexample.com.").is_subdomain_of(&name("example.com.")));
        assert!(!name("example.com.").is_subdomain_of(&name("a.example.com.")));
    }

    #[test]
    fn parent_walks_up() {
        assert_eq!(name("a.b.c.").parent_name(), Some(name("b.c.")));
        assert_eq!(name(".").parent_name(), None);
    }

    proptest::proptest! {
        #[test]
        fn canonicalization_is_idempotent(
            labels in proptest::collection::vec("[a-zA-Z0-9]{1,10}", 1..5)
        ) {
            let text = format!("{}.", labels.join("."));
            let parsed = Name::from_ascii(&text).unwrap();
            let canonical = parsed.canonical();
            proptest::prop_assert_eq!(&canonical, &canonical.canonical());
            proptest::prop_assert!(parsed.is_subdomain_of(&parsed));
            proptest::prop_assert!(canonical.is_subdomain_of(&parsed));
        }
    }
}
