//! Lists: `items`, `next_cursor`, `limit` and `cursor`.

use aws_lc_rs::digest::{SHA256, digest};
use serde::Serialize;
use utoipa::ToSchema;

use crate::problem::Failure;

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
/// Hex digits of the filter's hash in front of the position.
const TAG: usize = 16;

#[derive(Debug, Serialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Opaque. Valid only with the same filter.
    #[schema(required)]
    pub next_cursor: Option<String>,
}

/// For the parts of a query that do not belong to the filter of a cursor. `skip_serializing` would also take
/// them out of the API description.
pub fn always<T>(_: &T) -> bool {
    true
}

/// One request for a page. `filter` is everything that decides which rows the list has.
pub struct Paging {
    pub limit: u32,
    tag: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<String> {
    let digits: Option<Vec<u8>> = text
        .bytes()
        .map(|b| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        })
        .collect();
    let digits = digits.filter(|digits| digits.len() % 2 == 0)?;
    String::from_utf8(
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect(),
    )
    .ok()
}

impl Paging {
    pub fn new(filter: &impl Serialize, limit: Option<u32>) -> Result<Self, Failure> {
        let limit = limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            let message = "This is a number from 1 to 200.";
            return Err(Failure::field("limit", "invalid", message));
        }
        let filter = serde_json::to_vec(filter).unwrap_or_default();
        let mut tag = hex(digest(&SHA256, &filter).as_ref());
        tag.truncate(TAG);
        Ok(Self { limit, tag })
    }

    /// The position in the list that a cursor stands for. The position needs no protection: what the
    /// caller may see is decided again for every page.
    pub fn position<T>(
        &self,
        cursor: Option<&str>,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<T>, Failure> {
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        let position = cursor.strip_prefix(&self.tag).and_then(unhex);
        match position.and_then(|position| parse(&position)) {
            Some(position) => Ok(Some(position)),
            None => Err(Failure::field(
                "cursor",
                "invalid",
                "The cursor does not belong to this list and filter.",
            )),
        }
    }

    /// `rows` were read with [`Paging::fetch`], so an extra one says that there is another page.
    pub fn page<R, T>(
        &self,
        mut rows: Vec<R>,
        position: impl Fn(&R) -> String,
        view: impl FnMut(R) -> T,
    ) -> Page<T> {
        let more = rows.len() > self.limit as usize;
        rows.truncate(self.limit as usize);
        let last = rows.last().filter(|_| more);
        let next_cursor = last.map(|last| self.cursor(&position(last)));
        Page {
            items: rows.into_iter().map(view).collect(),
            next_cursor,
        }
    }

    pub fn cursor(&self, position: &str) -> String {
        format!("{}{}", self.tag, hex(position.as_bytes()))
    }

    pub const fn fetch(&self) -> u32 {
        self.limit + 1
    }
}

/// A list that always fits on one page.
pub fn whole<T>(items: Vec<T>) -> Page<T> {
    Page {
        items,
        next_cursor: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_works_only_with_its_own_filter() {
        let paging = Paging::new(&("accounts", 1), Some(2)).unwrap();
        let page = paging.page(vec![1, 2, 3], ToString::to_string, |n| n);
        assert_eq!(page.items, [1, 2]);
        let cursor = page.next_cursor.unwrap();
        let parse = |text: &str| text.parse::<u32>().ok();
        assert_eq!(paging.position(Some(&cursor), parse).unwrap(), Some(2));
        let last = paging.page(vec![3], ToString::to_string, |n| n);
        assert!(last.next_cursor.is_none());

        let other = Paging::new(&("accounts", 2), None).unwrap();
        for bad in [cursor.as_str(), "", "é", &cursor[..TAG], "zz"] {
            assert!(other.position(Some(bad), parse).is_err(), "{bad}");
        }
        assert!(Paging::new(&(), Some(0)).is_err());
        assert!(Paging::new(&(), Some(201)).is_err());
    }
}
