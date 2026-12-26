//! Reading a list one page at a time.
//!
//! A row is known by its UUIDv7 id, which sorts by when the row was made. The place to go on
//! from is the id of the last row that was read, so a row that is added or removed meanwhile
//! neither repeats another one nor hides it.

use uuid::Uuid;

/// Which part of a list to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// How many rows at most.
    pub limit: i64,
    /// The last row of the page before. `None` starts from the top.
    pub after: Option<Uuid>,
}

impl Page {
    /// The top of a list.
    #[must_use]
    pub fn first(limit: i64) -> Self {
        Self { limit, after: None }
    }

    /// How many rows to query: one more than the page has, to learn whether it is the last.
    pub(crate) fn probe(&self) -> i64 {
        self.limit + 1
    }

    /// The page out of the [`Self::probe`] rows that were queried.
    pub(crate) fn cut<T>(&self, mut rows: Vec<T>, id: impl Fn(&T) -> Uuid) -> Listed<T> {
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        Listed {
            next: rows.last().map(id).filter(|_| has_more),
            rows,
        }
    }
}

/// A page that was read.
#[derive(Debug, Clone)]
pub struct Listed<T> {
    /// Its rows.
    pub rows: Vec<T>,
    /// The [`Page::after`] of the page that follows, unless this is the last one.
    pub next: Option<Uuid>,
}

impl<T> Listed<T> {
    /// The same page of something made from each row.
    pub(crate) fn map<U>(self, make: impl FnMut(T) -> U) -> Listed<U> {
        Listed {
            rows: self.rows.into_iter().map(make).collect(),
            next: self.next,
        }
    }
}
