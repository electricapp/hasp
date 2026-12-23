//! Just enough DER to read certificates and timestamps. Everything here returns
//! `None` for input that is not exactly what was asked for.

/// One element: its tag, its contents, and all of its bytes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Element<'a> {
    pub(super) tag: u8,
    pub(super) value: &'a [u8],
    pub(super) whole: &'a [u8],
}

pub(super) const BOOLEAN: u8 = 0x01;
pub(super) const INTEGER: u8 = 0x02;
pub(super) const BIT_STRING: u8 = 0x03;
pub(super) const OCTET_STRING: u8 = 0x04;
pub(super) const OID: u8 = 0x06;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;

/// Tag of the constructed context-specific element `[number]`.
pub(super) const fn context(number: u8) -> u8 {
    0xA0 | number
}

/// Reads the elements of a SEQUENCE or SET one after the other.
#[derive(Debug, Clone, Copy)]
pub(super) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(super) const fn new(contents: &'a [u8]) -> Self {
        Self(contents)
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn any(&mut self) -> Option<Element<'a>> {
        let (&tag, rest) = self.0.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let (bytes, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            if bytes.is_empty() || bytes.len() > 4 {
                return None;
            }
            let length = bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b));
            (length, rest)
        };
        let (value, rest) = rest.split_at_checked(length)?;
        let whole = &self.0[..self.0.len() - rest.len()];
        self.0 = rest;
        Some(Element { tag, value, whole })
    }

    /// The next element, which has to have this tag.
    pub(super) fn expect(&mut self, tag: u8) -> Option<Element<'a>> {
        self.any().filter(|element| element.tag == tag)
    }

    /// The next element if it has this tag. Otherwise it stays unread.
    pub(super) fn optional(&mut self, tag: u8) -> Option<Element<'a>> {
        if self.0.first() == Some(&tag) {
            self.any()
        } else {
            None
        }
    }

    /// Everything that is left, or `None` if any of it is malformed.
    pub(super) fn all(mut self) -> Option<Vec<Element<'a>>> {
        let mut elements = Vec::new();
        while !self.is_empty() {
            elements.push(self.any()?);
        }
        Some(elements)
    }
}

/// Read `bytes`, which has to be a single element with this tag.
pub(super) fn single(tag: u8, bytes: &[u8]) -> Option<Element<'_>> {
    let mut reader = Reader::new(bytes);
    let element = reader.expect(tag)?;
    reader.is_empty().then_some(element)
}

/// Contents of a BIT STRING that is a whole number of bytes.
pub(super) fn bit_string<'a>(element: &Element<'a>) -> Option<&'a [u8]> {
    let (&unused_bits, bytes) = element.value.split_first()?;
    (element.tag == BIT_STRING && unused_bits == 0).then_some(bytes)
}

/// A UTC time in seconds since 1970. Fractions of a second are dropped.
pub(super) fn time(element: &Element<'_>) -> Option<i64> {
    let text = std::str::from_utf8(element.value).ok()?.strip_suffix('Z')?;
    let digits = match element.tag {
        // Two-digit years run from 1950 to 2049.
        UTC_TIME => format!("{}{text}", if text < "50" { "20" } else { "19" }),
        GENERALIZED_TIME => text.split('.').next()?.to_string(),
        _ => return None,
    };
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |from: usize, to: usize| &digits[from..to];
    super::provenance::parse_iso8601_utc(&format!(
        "{}-{}-{}T{}:{}:{}Z",
        part(0, 4),
        part(4, 6),
        part(6, 8),
        part(8, 10),
        part(10, 12),
        part(12, 14)
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        let long = [&[OCTET_STRING, 0x81, 0xC8][..], &[7; 200], &[INTEGER, 1, 5]].concat();
        let mut reader = Reader::new(&long);
        let first = reader.expect(OCTET_STRING).unwrap();
        assert_eq!((first.value.len(), first.whole.len()), (200, 203));
        assert!(reader.optional(SEQUENCE).is_none(), "not there");
        assert_eq!(reader.expect(INTEGER).unwrap().value, [5]);
        assert!(reader.is_empty(), "everything was read");
    }

    #[test]
    fn refuses_what_does_not_add_up() {
        for bad in [
            &[][..],
            &[0x30],
            &[0x30, 5, 1, 2],
            &[0x30, 0x80, 0, 0],
            &[0x30, 0x85, 0, 0, 0, 0, 1, 0],
            &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0],
        ] {
            assert!(Reader::new(bad).any().is_none(), "{bad:x?}");
        }
        assert!(Reader::new(&[2, 1, 1, 2]).all().is_none(), "cut off");
        assert!(single(INTEGER, &[2, 1, 1, 0]).is_none(), "extra byte");
    }

    #[test]
    fn reads_both_kinds_of_time() {
        let read = |tag, value: &str| {
            time(&Element {
                tag,
                value: value.as_bytes(),
                whole: &[],
            })
        };
        assert_eq!(read(UTC_TIME, "700101000001Z"), Some(1));
        assert_eq!(read(UTC_TIME, "260806195904Z"), Some(1_786_046_344));
        assert_eq!(
            read(GENERALIZED_TIME, "20260806195904Z"),
            Some(1_786_046_344)
        );
        assert_eq!(
            read(GENERALIZED_TIME, "20260806195904.75Z"),
            Some(1_786_046_344)
        );
        for bad in [
            "260806195904",
            "2608061959Z",
            "261306195904Z",
            "26080619590éZ",
        ] {
            assert_eq!(read(UTC_TIME, bad), None, "{bad}");
        }
        assert_eq!(read(OCTET_STRING, "260806195904Z"), None);
    }
}
