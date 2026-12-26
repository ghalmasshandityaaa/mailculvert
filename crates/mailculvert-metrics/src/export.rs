//! Answers as files, written while they are read.

use bytes::Bytes;
use futures_util::{Stream, stream};
use mailculvert_domain::permission::Scope;
use serde_json::json;

use crate::{
    calendar::{Bucket, rfc3339},
    catalogue::Dimension,
    database::{MetricsStore, State},
    query::{Key, Line, Plan, Point, Query, QueryError, Reader},
};

/// Points of one series read at once.
const PART: usize = 24;
/// An export leaves nothing out, so it refuses what it could not hold.
const MAX_SERIES: usize = 10_000;
const MAX_POINTS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
}

/// A CSV cell. Spreadsheets run text that begins like a formula, so such text gets an apostrophe in front.
/// Numbers of this module are never negative and need none.
pub fn cell(text: &str) -> String {
    let is_formula = text.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']);
    let guard = if is_formula { "'" } else { "" };
    if text.contains([',', '"', '\n', '\r', '\t']) {
        format!("\"{guard}{}\"", text.replace('"', "\"\""))
    } else {
        format!("{guard}{text}")
    }
}

fn note(point: &Point) -> &'static str {
    use crate::query::Note;
    match point.note {
        None => "",
        Some(Note::Partial) => "partial",
        Some(Note::Gap) => "gap",
        Some(Note::Missing) => "missing",
        Some(Note::TooFew) => "too_few",
    }
}

struct Writer {
    format: Format,
    measure: String,
    unit: &'static str,
    group_by: Vec<Dimension>,
    is_first: bool,
}

impl Writer {
    fn head(&self, query: &Query, range: &Bucket, state: &State) -> String {
        match self.format {
            Format::Csv => {
                let mut names = vec!["start", "end"];
                names.extend(self.group_by.iter().map(|dimension| dimension.as_str()));
                names.extend(["measure", "unit", "value", "sample", "note"]);
                names.join(",") + "\r\n"
            }
            Format::Json => {
                let head = json!({
                    "measure": self.measure,
                    "unit": self.unit,
                    "from": rfc3339(range.start),
                    "to": rfc3339(range.end),
                    "time_zone": query.zone,
                    "complete_to": state.complete_to.map(rfc3339),
                });
                let mut text = head.to_string();
                // The rows follow inside of the same object.
                text.pop();
                text + ",\"rows\":["
            }
        }
    }

    fn rows(&mut self, lines: &[Line]) -> String {
        let mut text = String::new();
        let points = lines.first().map_or(0, |line| line.points.len());
        for i in 0..points {
            for line in lines {
                self.row(&line.key, &line.points[i], &mut text);
            }
        }
        text
    }

    fn row(&mut self, key: &Key, point: &Point, text: &mut String) {
        let (start, end) = (rfc3339(point.start), rfc3339(point.end));
        match self.format {
            Format::Csv => {
                let value = point.value.map(|value| value.to_string());
                let mut cells = vec![cell(&start), cell(&end)];
                cells.extend(key.iter().map(|value| cell(value)));
                cells.extend([cell(&self.measure), cell(self.unit)]);
                cells.extend([value.unwrap_or_default(), point.sample.to_string()]);
                cells.push(note(point).to_owned());
                text.push_str(&cells.join(","));
                text.push_str("\r\n");
            }
            Format::Json => {
                let mut row = json!({
                    "start": start, "end": end, "value": point.value, "sample": point.sample,
                    "note": point.note,
                });
                for (dimension, value) in self.group_by.iter().zip(key) {
                    row[dimension.as_str()] = json!(value);
                }
                if !std::mem::take(&mut self.is_first) {
                    text.push(',');
                }
                text.push_str(&row.to_string());
            }
        }
    }

    const fn tail(&self) -> &'static str {
        match self.format {
            Format::Csv => "",
            Format::Json => "]}",
        }
    }
}

struct Job {
    store: MetricsStore,
    scopes: Vec<Scope>,
    query: Query,
    plan: Plan,
    keys: Vec<Key>,
    writer: Writer,
    /// The next point.
    next: usize,
    is_over: bool,
}

impl Job {
    async fn part(&mut self) -> Result<Option<Bytes>, QueryError> {
        if self.is_over {
            return Ok(None);
        }
        let end = (self.next + PART).min(self.plan.points.len());
        let points = self.plan.points[self.next..end].to_vec();
        let (Some(first), Some(last)) = (points.first(), points.last()) else {
            self.is_over = true;
            let tail = self.writer.tail();
            return Ok((!tail.is_empty()).then(|| Bytes::from_static(tail.as_bytes())));
        };
        let plan = Plan {
            level: self.plan.level,
            range: first.start..last.end,
            points,
        };
        let reader = Reader::new(&self.scopes, &self.query, plan);
        let mut tx = self.store.db.read().await?;
        let lines = reader.export(&mut tx, &self.keys).await?;
        self.next = end;
        Ok(Some(self.writer.rows(&lines).into()))
    }
}

impl MetricsStore {
    /// Every series and every point of a query as a file; `top`, `order` and `compare` do not apply. The
    /// stream holds a small part of it at a time. After an error it ends: the file is then incomplete,
    /// and whoever sends it must break the connection off instead of closing it normally.
    pub async fn export(
        &self,
        scopes: Vec<Scope>,
        query: Query,
        format: Format,
    ) -> Result<impl Stream<Item = Result<Bytes, QueryError>> + Send + use<>, QueryError> {
        query.check()?;
        let when = (query.step, &query.zone);
        let plan = Plan::new(self, when, &query.range, MAX_POINTS)?;
        let mut tx = self.db.read().await?;
        let state = State::load(&mut tx).await?;
        let mut keys = if query.group_by.is_empty() {
            vec![Key::new()]
        } else {
            let reader = Reader::new(&scopes, &query, plan.clone());
            reader.totals(&mut tx).await?.into_keys().collect()
        };
        drop(tx);
        if keys.len() > MAX_SERIES {
            return Err(QueryError::TooMuchData);
        }
        keys.sort_unstable();
        let writer = Writer {
            format,
            measure: query.measure.code(),
            unit: query.measure.unit().as_str(),
            group_by: query.group_by.clone(),
            is_first: true,
        };
        let head = Bytes::from(writer.head(&query, &plan.range, &state));
        let job = Job {
            store: self.clone(),
            scopes,
            query,
            plan,
            keys,
            writer,
            next: 0,
            is_over: false,
        };
        let parts = stream::unfold(job, |mut job| async {
            match job.part().await {
                Ok(part) => part.map(|part| (Ok(part), job)),
                Err(error) => {
                    job.is_over = true;
                    // Without the tail, which would make the file look complete.
                    job.writer.format = Format::Csv;
                    Some((Err(error), job))
                }
            }
        });
        Ok(futures_util::StreamExt::chain(
            stream::iter([Ok(head)]),
            parts,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_that_looks_like_a_formula_is_disarmed() {
        for (text, safe) in [
            ("=1+1", "'=1+1"),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\t=1", "\"'\t=1\""),
            ("\r=1", "\"'\r=1\""),
            (
                "=HYPERLINK(\"x\",\"y\")",
                "\"'=HYPERLINK(\"\"x\"\",\"\"y\"\")\"",
            ),
            ("a=1", "a=1"),
            ("a,b", "\"a,b\""),
        ] {
            assert_eq!(cell(text), safe);
        }
    }
}
