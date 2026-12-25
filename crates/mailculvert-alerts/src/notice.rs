//! What people read. One notice tells about many subjects, and every channel writes it in its own
//! format, in which a name can be nothing but text.

use mailculvert_domain::{id::NoticeId, time::Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    facts::{About, Subject},
    rule::{ConditionKind, Severity},
};

/// Subjects named in one notice; the rest is counted.
pub(crate) const MAX_LINES: usize = 10;
const MAX_NAME: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeKind {
    Opened,
    Reminder,
    /// Nobody acknowledged in time.
    Escalated,
    Recovered,
    /// Resolved by an operator, whatever the condition says.
    Closed,
    /// The hourly limit held notices back.
    Summary,
    Test,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub subject: Subject,
    pub name: String,
    pub detail: String,
}

/// Holds only what its reader may see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// The same when it is sent again.
    pub id: NoticeId,
    pub kind: NoticeKind,
    pub severity: Severity,
    /// `None` for a summary and a test.
    pub condition: Option<ConditionKind>,
    /// Name of the rule.
    pub rule: Option<String>,
    pub at: Timestamp,
    pub subjects: Vec<Line>,
    /// Subjects that are not listed.
    pub more: u64,
    /// Shared subjects that the reader uses but may not see by name.
    pub unnamed: u64,
    /// For a summary: how many notices were held back.
    pub withheld: u64,
}

/// Fixed words for a subject whose name is not shown.
pub(crate) const fn unnamed(about: &About) -> &'static str {
    match about.subject {
        Subject::Account(_) => "A shared sending account",
        Subject::Limit(_) => "A shared limit",
        _ => "A shared resource",
    }
}

/// One line without control characters and without characters that change the direction of the text
/// around them.
pub(crate) fn clean(name: &str) -> String {
    let is_unsafe = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    let safe = name.chars().map(|c| if is_unsafe(c) { ' ' } else { c });
    safe.take(MAX_NAME).collect()
}

/// How a channel writes text. Everything but names is our own and needs no escaping in any of them.
pub(crate) struct Markup {
    pub name: fn(&str) -> String,
    pub strong: (&'static str, &'static str),
    /// In UTF-16 units, which no service counts as less than one character.
    pub limit: usize,
}

impl Notice {
    /// A summary and a test tell about no subject.
    pub(crate) const fn plain(
        id: NoticeId,
        kind: NoticeKind,
        severity: Severity,
        at: Timestamp,
        withheld: u64,
    ) -> Self {
        Self {
            id,
            kind,
            severity,
            condition: None,
            rule: None,
            at,
            subjects: Vec::new(),
            more: 0,
            unnamed: 0,
            withheld,
        }
    }

    /// Only fixed words.
    pub(crate) fn title(&self) -> String {
        let severity = match self.severity {
            Severity::Critical => "Critical",
            Severity::Warning => "Warning",
        };
        let what = self.condition.map_or("", ConditionKind::title);
        match self.kind {
            NoticeKind::Opened => format!("{severity}: {what}"),
            NoticeKind::Reminder => format!("{severity}, still open: {what}"),
            NoticeKind::Escalated => format!("{severity}, not acknowledged: {what}"),
            NoticeKind::Recovered => format!("Recovered: {what}"),
            NoticeKind::Closed => format!("Closed by an operator: {what}"),
            NoticeKind::Summary => "More alerts than the hourly limit".to_owned(),
            NoticeKind::Test => "Test from Mailculvert".to_owned(),
        }
    }

    /// Lists as many subjects as fit and counts the others, so markup is never cut in the middle.
    pub(crate) fn write(&self, markup: &Markup) -> String {
        let (open, close) = markup.strong;
        let title = format!("{open}{}{close}\n", self.title());
        let mut foot = String::new();
        if self.unnamed > 0 {
            foot += &format!(
                "{} shared with others, which your mail uses\n",
                self.unnamed
            );
        }
        match self.kind {
            NoticeKind::Summary => {
                foot += &format!(
                    "{} notices of the last hour were not sent here. The dashboard has all incidents.\n",
                    self.withheld
                );
            }
            NoticeKind::Test => foot += "This channel works.\n",
            _ => {}
        }
        if let Some(rule) = &self.rule {
            foot += &format!("Rule: {}\n", (markup.name)(&clean(rule)));
        }
        foot += &format!("{} (UTC)", utc(self.at));
        let others = |n: u64| format!("and {n} more\n");
        let total = self.more + self.subjects.len() as u64;
        // The longest count that can become necessary has its room from the start.
        let mut room = markup
            .limit
            .saturating_sub(width(&title) + width(&foot) + width(&others(total)));
        let mut text = title;
        let mut left = total;
        for subject in &self.subjects {
            let line = format!(
                "{}: {}\n",
                (markup.name)(&clean(&subject.name)),
                subject.detail
            );
            let Some(rest) = room.checked_sub(width(&line)) else {
                break;
            };
            room = rest;
            left -= 1;
            text += &line;
        }
        if left > 0 {
            text += &others(left);
        }
        text + &foot
    }
}

fn width(text: &str) -> usize {
    text.encode_utf16().count()
}

/// `2026-01-01 00:00:05`
fn utc(at: Timestamp) -> String {
    let at = jiff::Timestamp::from_microsecond(at.as_micros()).unwrap_or_default();
    at.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

/// As everywhere in the HTTP API.
pub(crate) fn rfc3339(at: Timestamp) -> String {
    let at = jiff::Timestamp::from_microsecond(at.as_micros()).unwrap_or_default();
    at.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}
