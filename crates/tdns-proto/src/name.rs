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
        Name::from_labels(
            self.iter()
                .map(|label| label.to_ascii_lowercase())
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| self.clone())
    }

    fn is_subdomain_of(&self, zone: &Name) -> bool {
        let labels: Vec<_> = self.iter().collect();
        let zone_labels: Vec<_> = zone.iter().collect();
        labels.len() >= zone_labels.len()
            && labels[labels.len() - zone_labels.len()..]
                .iter()
                .zip(zone_labels.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    fn parent_name(&self) -> Option<Name> {
        let mut labels: Vec<_> = self.iter().collect();
        if labels.is_empty() {
            return None;
        }
        labels.remove(0);
        Name::from_labels(labels).ok()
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
