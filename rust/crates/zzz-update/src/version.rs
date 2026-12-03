//! Comparing release versions.
//!
//! The tags this repository has actually published are `v3.4.0`, `3.3.1`, `3.3`,
//! `3.2.1` and `ok`, so a strict semver parse would reject half of them. What is
//! needed is only "is `latest` newer than `current`", and the leading
//! `digits.digits[.digits]` is always the game version that matters; whatever
//! follows (a `-dirty` suffix, a release title) is ignored.

use std::fmt;

/// A release version, as the first three numbers of a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    /// Parses `v3.4.0`, `3.3.1`, `3.3`, `3.2 with live import`; `None` when the
    /// text does not start with a number (`ok`, `g1a2b3c`, an empty string).
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text
            .strip_prefix('v')
            .or_else(|| text.strip_prefix('V'))
            .unwrap_or(text);
        let head: String = text
            .chars()
            .take_while(|character| character.is_ascii_digit() || *character == '.')
            .collect();
        if head.is_empty() {
            return None;
        }
        let mut numbers = [0u32; 3];
        for (count, piece) in head.split('.').enumerate() {
            if count == 3 {
                break;
            }
            if piece.is_empty() {
                return None;
            }
            numbers[count] = piece.parse().ok()?;
        }
        Some(Self {
            major: numbers[0],
            minor: numbers[1],
            patch: numbers[2],
        })
    }

    /// Whether this release is newer than `current`.
    pub fn is_newer_than(&self, current: &Self) -> bool {
        self > current
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} parses"))
    }

    #[test]
    fn parses_every_tag_shape_this_repo_has_used() {
        assert_eq!(
            version("v3.4.0"),
            Version {
                major: 3,
                minor: 4,
                patch: 0
            }
        );
        assert_eq!(
            version("3.3.1"),
            Version {
                major: 3,
                minor: 3,
                patch: 1
            }
        );
        assert_eq!(
            version("3.3"),
            Version {
                major: 3,
                minor: 3,
                patch: 0
            }
        );
        assert_eq!(
            version("3.2 with live import"),
            Version {
                major: 3,
                minor: 2,
                patch: 0
            }
        );
        // A development checkout: the tag it is based on is the comparable part.
        assert_eq!(
            version("3.4.0-3-gabc123-dirty"),
            Version {
                major: 3,
                minor: 4,
                patch: 0
            }
        );
    }

    #[test]
    fn refuses_text_without_a_number() {
        assert_eq!(Version::parse("ok"), None);
        assert_eq!(Version::parse("g1a2b3c"), None);
        assert_eq!(Version::parse(""), None);
        assert_eq!(Version::parse("3."), None);
    }

    #[test]
    fn orders_by_numbers_not_by_text() {
        assert!(version("3.10.0").is_newer_than(&version("3.9.0")));
        assert!(version("3.4.1").is_newer_than(&version("3.4.0")));
        assert!(!version("3.4.0").is_newer_than(&version("3.4.0")));
        assert!(!version("3.3.9").is_newer_than(&version("3.4.0")));
    }
}
