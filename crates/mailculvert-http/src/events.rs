//! Server-sent events: what changed, by identifier only.

use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Mutex, PoisonError},
};

use axum::{
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
};
use futures_util::{Stream, stream};
use mailculvert_app::{
    admin::{Change, Signal, Subject, Subscription},
    identity::{Session, Visit},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, id::SessionId};
use serde_json::json;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

use crate::{
    App,
    access::{SignedIn, session_cookie},
    edge::Arrival,
    problem::{Failure, Problem},
};

/// Every event has the same ID. A browser sends it back when it reconnects, which says that it may have
/// missed something. A counter would tell one tenant how busy the others are.
const EVENT_ID: &str = "live";

/// Open streams, in total and per session.
#[derive(Default)]
pub struct Streams(Mutex<HashMap<SessionId, usize>>);

/// One stream's place. Dropping it frees the place.
struct Slot {
    app: App,
    session: SessionId,
}

impl Slot {
    fn take(app: &App, session: SessionId) -> Result<Self, Failure> {
        let mut open = app.streams.0.lock().unwrap_or_else(PoisonError::into_inner);
        if open.values().sum::<usize>() >= app.config.max_streams {
            return Err(ErrorCode::CapacityExhausted.into());
        }
        let own = open.entry(session).or_default();
        if *own >= app.config.max_streams_per_session {
            return Err(ErrorCode::RateLimited.into());
        }
        *own += 1;
        drop(open);
        Ok(Self {
            app: app.clone(),
            session,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let streams = &self.app.streams.0;
        let mut open = streams.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = open.get_mut(&self.session) {
            *own -= 1;
            if *own == 0 {
                open.remove(&self.session);
            }
        }
    }
}

struct Live {
    app: App,
    session: Session,
    cookie: Secret<String>,
    visit: Visit,
    changes: Subscription,
    recheck: Interval,
    /// Waits to be sent before anything else.
    first: Option<Event>,
    _slot: Slot,
}

fn event(change: &Change) -> Event {
    let (name, data) = match change.subject {
        Subject::Message(id) => ("message.changed", json!({ "id": id })),
        Subject::Queue => ("queue.changed", json!({})),
        Subject::Account(id) => ("account.changed", json!({ "id": id })),
    };
    named(name, &data.to_string())
}

fn named(name: &str, data: &str) -> Event {
    Event::default().id(EVENT_ID).event(name).data(data)
}

impl Live {
    /// Loads session and grants again. Any failure ends the stream; the browser comes back if it may.
    async fn is_still_allowed(&mut self) -> bool {
        let identity = &self.app.identity;
        match identity.recheck(self.cookie.expose(), &self.visit).await {
            Ok(session) => {
                self.session = session;
                true
            }
            Err(_) => false,
        }
    }

    async fn next(&mut self) -> Option<Event> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }
        loop {
            tokio::select! {
                biased;
                () = self.app.stopping.cancelled() => return None,
                _ = self.recheck.tick() => {
                    if !self.is_still_allowed().await {
                        return None;
                    }
                }
                signal = self.changes.next() => match signal {
                    None => return Some(named("resync", "{}")),
                    Some(Signal::SessionEnded(id)) => {
                        if id == self.session.id && !self.is_still_allowed().await {
                            return None;
                        }
                    }
                    Some(Signal::Change(change)) => {
                        // The time counts now, not when the stream was opened: a grant may have expired.
                        let caller = self.session.caller.at(self.app.clock.now());
                        if change.is_visible_to(&caller) {
                            return Some(event(&change));
                        }
                    }
                }
            }
        }
    }
}

fn run(live: Live) -> impl Stream<Item = Result<Event, Infallible>> {
    stream::unfold(live, |mut live| async move {
        let event = live.next().await?;
        Some((Ok(event), live))
    })
}

/// Says what changed in the caller's scopes: `message.changed`, `queue.changed`, `account.changed`.
/// `resync` means that events were lost and everything should be loaded again.
#[utoipa::path(get, path = "/api/v1/events", tag = "events",
    params(("Last-Event-ID" = Option<String>, Header)),
    responses((status = 200, content_type = "text/event-stream", body = String), (status = 401, body = Problem),
        (status = 429, body = Problem), (status = 503, body = Problem)))]
pub async fn events(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    arrival: Arrival,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let slot = Slot::take(&app, session.id)?;
    let cookie = session_cookie(&headers).ok_or(ErrorCode::AuthenticationRequired)?;
    let period = app.config.stream_recheck;
    let mut recheck = interval_at(Instant::now() + period, period);
    recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let first = if headers.contains_key("last-event-id") {
        named("resync", "{}")
    } else {
        // An ID without data tells the browser what to send back, and starts no event.
        Event::default().id(EVENT_ID)
    };
    let live = Live {
        cookie: Secret::new(cookie.to_owned()),
        visit: arrival.visit(&headers),
        changes: app.admin.changes().subscribe(),
        recheck,
        first: Some(first),
        _slot: slot,
        session,
        app,
    };
    let mut response = Sse::new(run(live))
        .keep_alive(KeepAlive::default())
        .into_response();
    // Without this, nginx collects events before it passes them on.
    response.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(response)
}
