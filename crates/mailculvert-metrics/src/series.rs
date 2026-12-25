//! Combinations of dimension values, each stored once, with a limit on how many there can be.

use std::collections::{HashMap, HashSet};

use mailculvert_store::sql::{Fault, Tx};

use crate::catalogue::Dimension;

/// Stands for values beyond the limit.
pub(crate) const OTHER: &str = "other";
/// Stands for a value that does not apply, such as the account of a message nobody has sent yet.
pub(crate) const NONE: &str = "none";

/// Only these can have any number of values. The others are codes of this program.
const OPEN: [Dimension; 4] = [
    Dimension::Workspace,
    Dimension::Project,
    Dimension::Provider,
    Dimension::Account,
];

#[derive(Clone, Copy, Debug)]
pub(crate) struct Caps {
    /// Distinct values, in the order of [`OPEN`].
    pub values: [usize; 4],
    /// Combinations. After that every open dimension of a new one is folded.
    pub series: usize,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            values: [1000, 5000, 100, 2000],
            series: 50_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Series {
    /// By [`Dimension`].
    pub values: [Box<str>; Dimension::COUNT],
    pub reports: bool,
}

/// The table `series` in memory. Only right as long as no other consumer writes, so it is thrown away
/// whenever the position is not where this one left it.
pub(crate) struct Book {
    ids: HashMap<Series, i64>,
    known: [HashSet<Box<str>>; 4],
    caps: Caps,
    pub next: i64,
    /// Not stored yet.
    pub fresh: Vec<(i64, Series)>,
}

impl Book {
    pub async fn load(tx: &mut Tx, next: i64, caps: Caps) -> Result<Self, Fault> {
        let mut book = Self {
            ids: HashMap::new(),
            known: Default::default(),
            caps,
            next,
            fresh: Vec::new(),
        };
        for (id, series) in read(tx).await? {
            book.insert(id, series);
        }
        Ok(book)
    }

    fn insert(&mut self, id: i64, series: Series) {
        for (known, dimension) in self.known.iter_mut().zip(OPEN) {
            let value = &series.values[dimension as usize];
            if !matches!(&**value, OTHER | NONE) && !known.contains(value) {
                known.insert(value.clone());
            }
        }
        self.ids.insert(series, id);
    }

    /// The ID of a combination, and whether a value was folded into [`OTHER`].
    pub fn id(&mut self, mut series: Series) -> (i64, bool) {
        if let Some(id) = self.ids.get(&series) {
            return (*id, false);
        }
        let mut folded = false;
        for ((known, cap), dimension) in self.known.iter().zip(self.caps.values).zip(OPEN) {
            let value = &mut series.values[dimension as usize];
            if &**value != NONE && known.len() >= cap && !known.contains(value) {
                *value = OTHER.into();
                folded = true;
            }
        }
        if self.ids.len() >= self.caps.series && !self.ids.contains_key(&series) {
            for dimension in OPEN {
                series.values[dimension as usize] = OTHER.into();
            }
            folded = true;
        }
        if let Some(id) = self.ids.get(&series) {
            return (*id, folded);
        }
        let id = self.next;
        self.next += 1;
        self.fresh.push((id, series.clone()));
        self.insert(id, series);
        (id, folded)
    }
}

pub(crate) async fn read(tx: &mut Tx) -> Result<Vec<(i64, Series)>, Fault> {
    let rows = tx.rows("SELECT * FROM series ORDER BY id", &[]).await?;
    let mut all = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut values: [Box<str>; Dimension::COUNT] = Default::default();
        for (value, dimension) in values.iter_mut().zip(Dimension::ALL) {
            *value = row.text(dimension.as_str())?.into();
        }
        let reports = row.flag("reports")?;
        all.push((row.int("id")?, Series { values, reports }));
    }
    Ok(all)
}
