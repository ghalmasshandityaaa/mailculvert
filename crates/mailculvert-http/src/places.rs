//! Places that are limited in total and for each key, such as a client network.
//!
//! When none is left, a newcomer takes one from somebody who only holds it. So many clients behind one
//! address, and a stranger among them who takes every place, still do not lock each other out: what arrives
//! at once is done before its turn to be pushed out comes. What the gateway is working on is never pushed out.
//!
//! Callers who have proved who they are share by [`Places::enter_fairly`] instead.

use std::{
    cmp::Reverse,
    collections::BTreeMap,
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Error,
    body::{Body, BodyDataStream, HttpBody},
};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use tokio::{sync::Notify, time::Instant};
use tokio_util::sync::CancellationToken;

pub struct Places<K> {
    total: usize,
    share: usize,
    /// Bytes for each key. All together have twice that.
    memory: Box<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<State<K>>,
    /// Told whenever something was given back or can be pushed out.
    changed: Notify,
}

struct State<K> {
    next: u64,
    /// In the order in which they were taken.
    taken: BTreeMap<u64, Taken<K>>,
    /// How many wait in [`Places::enter_fairly`].
    waiting: BTreeMap<K, u64>,
}

struct Taken<K> {
    key: K,
    used: Instant,
    holds: usize,
    /// Whoever holds the place waits for the client now, so it can be pushed out all the same.
    is_arriving: bool,
    bytes: u64,
    pushed_out: CancellationToken,
}

impl<K: Ord + Clone> State<K> {
    fn sum(&self, key: &K, weight: fn(&Taken<K>) -> u64) -> u64 {
        let own = self.taken.values().filter(|place| place.key == *key);
        own.map(weight).sum()
    }

    fn sums(&self, weight: fn(&Taken<K>) -> u64) -> BTreeMap<K, u64> {
        let mut sums = BTreeMap::new();
        for place in self.taken.values() {
            *sums.entry(place.key.clone()).or_insert(0) += weight(place);
        }
        sums
    }

    /// Ends the place with the highest rank that nothing holds; among equals the one used longest ago.
    fn push_out<R: Ord>(&mut self, rank: impl Fn(u64, &Taken<K>) -> Option<R>) -> bool {
        let may_go = |place: &Taken<K>| place.holds == 0 || place.is_arriving;
        let idle = self.taken.iter().filter(|(_, place)| may_go(place));
        let ranked =
            idle.filter_map(|(id, place)| Some((rank(*id, place)?, Reverse((place.used, *id)))));
        let Some((_, Reverse((_, id)))) = ranked.max() else {
            return false;
        };
        if let Some(place) = self.taken.remove(&id) {
            place.pushed_out.cancel();
        }
        true
    }

    /// Takes from the key that has the most, if that is more than `own`, or from `also`.
    fn push_out_of_most(
        &mut self,
        own: u64,
        also: Option<&K>,
        weight: fn(&Taken<K>) -> u64,
    ) -> bool {
        let sums = self.sums(weight);
        self.push_out(|_, place| {
            let sum = sums.get(&place.key).copied().unwrap_or(0);
            let may = sum > own || also == Some(&place.key);
            (may && weight(place) > 0).then(|| (sum, weight(place)))
        })
    }
}

impl<K: Ord + Clone> Places<K> {
    pub fn new(total: usize, share: usize) -> Self {
        Self {
            total,
            share,
            memory: Box::new(|| u64::MAX / 2),
            state: Mutex::new(State {
                next: 0,
                taken: BTreeMap::new(),
                waiting: BTreeMap::new(),
            }),
            changed: Notify::new(),
        }
    }

    /// The memory for each key is asked for each time, because it can change.
    pub fn with_memory(self, for_each_key: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            memory: Box::new(for_each_key),
            ..self
        }
    }

    fn state(&self) -> MutexGuard<'_, State<K>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn enter(self: &Arc<Self>, key: K) -> Option<Arc<Place<K>>> {
        self.enter_within(key, self.share)
    }

    /// With another share than usual for this key.
    pub fn enter_within(self: &Arc<Self>, key: K, share: usize) -> Option<Arc<Place<K>>> {
        let mut state = self.state();
        let own = state.sum(&key, |_| 1);
        let has_room = if own >= share as u64 {
            state.push_out(|_, place| (place.key == key).then_some(()))
        } else if state.taken.len() >= self.total {
            state.push_out_of_most(own, Some(&key), |_| 1)
        } else {
            true
        };
        has_room.then(|| self.take(&mut state, key, 0))
    }

    /// A place that is held from the beginning, for one of several callers with equal rights.
    ///
    /// One alone can have its whole share. When all places are taken, whoever has fewer gets one from whoever
    /// has the most: at once if a request there still arrives, or else the next that is given back. Nobody
    /// who has more can take that one first, but nobody waits for it longer than `patience`.
    pub async fn enter_fairly(self: &Arc<Self>, key: K, patience: Duration) -> Option<Hold<K>> {
        let end = Instant::now() + patience;
        let mut waiting = None;
        loop {
            let mut changed = pin!(self.changed.notified());
            // From here on nothing is missed.
            changed.as_mut().enable();
            {
                let mut state = self.state();
                let sums = state.sums(|_| 1);
                let of = |key: &K| sums.get(key).copied().unwrap_or(0);
                let own = of(&key);
                if own >= self.share as u64 {
                    return None;
                }
                let is_next = !state.waiting.keys().any(|k| *k != key && of(k) < own);
                let has_room = state.taken.len() < self.total;
                // With one more than it has, or two callers would push each other out in turn.
                if is_next && (has_room || state.push_out_of_most(own + 1, None, |_| 1)) {
                    return Some(Hold(self.take(&mut state, key, 1)));
                }
                if waiting.is_none() {
                    let most = sums.values().max().copied().unwrap_or(0);
                    let others = state.waiting.get(&key).copied().unwrap_or(0);
                    if own + others >= most {
                        return None;
                    }
                    *state.waiting.entry(key.clone()).or_insert(0) += 1;
                    waiting = Some(Waiting {
                        places: self.as_ref(),
                        key: key.clone(),
                    });
                }
            }
            tokio::time::timeout_at(end, changed).await.ok()?;
        }
    }

    fn take(self: &Arc<Self>, state: &mut State<K>, key: K, holds: usize) -> Arc<Place<K>> {
        let id = state.next;
        state.next += 1;
        let pushed_out = CancellationToken::new();
        let taken = Taken {
            key,
            used: Instant::now(),
            holds,
            is_arriving: false,
            bytes: 0,
            pushed_out: pushed_out.clone(),
        };
        state.taken.insert(id, taken);
        Arc::new(Place {
            places: Arc::clone(self),
            id,
            pushed_out,
        })
    }
}

struct Waiting<'a, K: Ord + Clone> {
    places: &'a Places<K>,
    key: K,
}

impl<K: Ord + Clone> Drop for Waiting<'_, K> {
    fn drop(&mut self) {
        let mut state = self.places.state();
        if let Some(count) = state.waiting.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                state.waiting.remove(&self.key);
            }
        }
        drop(state);
        self.places.changed.notify_waiters();
    }
}

/// Dropping it gives it back, with its memory.
pub struct Place<K: Ord + Clone> {
    places: Arc<Places<K>>,
    id: u64,
    pushed_out: CancellationToken,
}

impl<K: Ord + Clone> Place<K> {
    /// Ends when somebody else took the place.
    pub async fn pushed_out(&self) {
        self.pushed_out.cancelled().await;
    }

    /// Keeps the place from being pushed out until the result is dropped. `None` when that has happened.
    pub fn hold(self: &Arc<Self>) -> Option<Hold<K>> {
        let mut state = self.places.state();
        state.taken.get_mut(&self.id)?.holds += 1;
        drop(state);
        Some(Hold(Arc::clone(self)))
    }

    pub fn touch(&self) {
        if let Some(place) = self.places.state().taken.get_mut(&self.id) {
            place.used = Instant::now();
        }
    }

    /// Since when nothing uses the place. `None` while something holds it.
    pub fn unused_since(&self) -> Option<Instant> {
        let state = self.places.state();
        let place = state.taken.get(&self.id)?;
        (place.holds == 0).then_some(place.used)
    }

    fn set_arriving(&self, is_arriving: bool) {
        if let Some(place) = self.places.state().taken.get_mut(&self.id) {
            place.is_arriving = is_arriving;
        }
        if is_arriving {
            self.places.changed.notify_waiters();
        }
    }

    /// Counts memory for this place. Refused when its key has used up its own part, or the place is gone.
    ///
    /// When only the others leave too little, one of them loses what is still arriving: who has more, or else
    /// who began earlier. That memory is free a moment later. While the gateway works on all of it, this waits.
    pub async fn charge(&self, bytes: u64) -> bool {
        loop {
            let mut changed = pin!(self.places.changed.notified());
            changed.as_mut().enable();
            if let Some(is_charged) = self.try_charge(bytes) {
                return is_charged;
            }
            changed.await;
        }
    }

    /// `None` when it has to wait for others.
    fn try_charge(&self, bytes: u64) -> Option<bool> {
        let mut state = self.places.state();
        let Some(place) = state.taken.get(&self.id) else {
            return Some(false);
        };
        let key = place.key.clone();
        let own = state.sum(&key, |place| place.bytes).saturating_add(bytes);
        let memory = (self.places.memory)();
        if own > memory {
            return Some(false);
        }
        while state.taken.values().map(|p| p.bytes).sum::<u64>() + bytes > memory * 2 {
            let is_earlier = |id, place: &Taken<K>| {
                (id < self.id && place.key != key && place.bytes > 0).then_some(())
            };
            let made_room = state.push_out_of_most(own, None, |place| place.bytes)
                || state.push_out(is_earlier);
            if !made_room {
                return None;
            }
        }
        if let Some(place) = state.taken.get_mut(&self.id) {
            place.bytes += bytes;
        }
        Some(true)
    }
}

/// The body of a request that holds its place. While the gateway waits for the client, others can have it.
pub struct Arriving<K: Ord + Clone> {
    body: BodyDataStream,
    place: Arc<Place<K>>,
    is_waiting: bool,
}

impl<K: Ord + Clone + Send + 'static> Arriving<K> {
    pub fn watch(body: Body, place: &Arc<Place<K>>) -> Body {
        if body.is_end_stream() {
            return body;
        }
        Body::from_stream(Self {
            body: body.into_data_stream(),
            place: Arc::clone(place),
            is_waiting: false,
        })
    }
}

impl<K: Ord + Clone> Stream for Arriving<K> {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let polled = self.body.poll_next_unpin(cx);
        if polled.is_pending() != self.is_waiting {
            self.is_waiting = polled.is_pending();
            self.place.set_arriving(self.is_waiting);
        }
        polled
    }
}

impl<K: Ord + Clone> Drop for Place<K> {
    fn drop(&mut self) {
        self.places.state().taken.remove(&self.id);
        self.places.changed.notify_waiters();
    }
}

pub struct Hold<K: Ord + Clone>(Arc<Place<K>>);

impl<K: Ord + Clone> Hold<K> {
    pub fn place(&self) -> &Arc<Place<K>> {
        &self.0
    }
}

impl<K: Ord + Clone> Drop for Hold<K> {
    fn drop(&mut self) {
        let mut state = self.0.places.state();
        if let Some(place) = state.taken.get_mut(&self.0.id) {
            place.holds -= 1;
            place.used = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(total: usize, share: usize) -> Arc<Places<u8>> {
        Arc::new(Places::new(total, share))
    }

    fn is_out(place: &Place<u8>) -> bool {
        place.pushed_out.is_cancelled()
    }

    #[test]
    fn a_newcomer_takes_the_place_of_the_same_key_that_was_unused_longest() {
        let places = places(10, 2);
        let other = places.enter(2).unwrap();
        let (first, second) = (places.enter(1).unwrap(), places.enter(1).unwrap());
        first.touch();
        let _third = places.enter(1).unwrap();
        assert!(is_out(&second) && !is_out(&first) && !is_out(&other));
        assert!(second.hold().is_none(), "it is gone");
    }

    #[test]
    fn what_is_held_stays() {
        let places = places(10, 1);
        let first = places.enter(1).unwrap();
        let hold = first.hold().unwrap();
        assert!(first.unused_since().is_none());
        assert!(places.enter(1).is_none());
        assert!(
            places.enter_within(1, 2).is_some(),
            "with a larger share it fits"
        );
        drop(hold);
        assert!(places.enter(1).is_some() && is_out(&first));
        drop(first);
        assert!(places.state().taken.is_empty(), "every place came back");
    }

    #[test]
    fn a_full_house_takes_from_whoever_has_the_most() {
        let places = places(4, 3);
        let many: Vec<_> = (0..3).map(|_| places.enter(1).unwrap()).collect();
        let _two = places.enter(2).unwrap();
        let _three = places.enter(3).unwrap();
        assert!(is_out(&many[0]) && !is_out(&many[1]));

        // Those who have few keep them, also when the others hold everything.
        let holds: Vec<_> = many[1..].iter().map(|p| p.hold().unwrap()).collect();
        assert!(places.enter(1).is_none());
        assert_eq!(holds.len(), 2);
    }

    #[test]
    fn memory_is_counted_in_bytes_and_shared_by_key() {
        let places = Arc::new(Places::new(10, 10).with_memory(|| 100));
        let first = places.enter(1).unwrap();
        for _ in 0..100 {
            assert_eq!(first.try_charge(1), Some(true), "it costs what it is");
        }
        let second = places.enter(1).unwrap();
        assert_eq!(second.try_charge(1), Some(false), "this key has no more");
        assert!(!is_out(&first), "its messages do not push each other out");

        let (other, third) = (places.enter(2).unwrap(), places.enter(3).unwrap());
        assert_eq!(other.try_charge(60), Some(true));
        assert_eq!(third.try_charge(40), Some(true));
        assert!(!is_out(&first));
        // Now 200 are in use, and key 1 has the most.
        assert_eq!(third.try_charge(10), Some(true));
        assert!(is_out(&first) && !is_out(&other));
        assert_eq!(first.try_charge(1), Some(false));
    }

    #[tokio::test]
    async fn two_keys_cannot_keep_the_memory_from_a_third() {
        let places = Arc::new(Places::new(10, 10).with_memory(|| 100));
        let stalled = [places.enter(1).unwrap(), places.enter(2).unwrap()];
        for place in &stalled {
            assert_eq!(place.try_charge(70), Some(true));
        }
        // It needs more than either of them has, and gets it because they began earlier.
        let third = places.enter(3).unwrap();
        for _ in 0..10 {
            assert_eq!(third.try_charge(10), Some(true));
        }
        assert!(is_out(&stalled[0]) && !is_out(&stalled[1]));

        // What the gateway works on stays, and the next one waits for it.
        let hold = third.hold().unwrap();
        let working = stalled[1].hold().unwrap();
        let fourth = places.enter(4).unwrap();
        assert_eq!(fourth.try_charge(40), None);
        let (charged, ()) = tokio::join!(fourth.charge(40), async {
            tokio::task::yield_now().await;
            drop(hold);
            drop(third);
        });
        assert!(charged && !is_out(&stalled[1]));
        drop(working);
    }

    const NOW: Duration = Duration::ZERO;
    const LONG: Duration = Duration::from_secs(3600);

    #[tokio::test(start_paused = true)]
    async fn one_caller_has_everything_until_another_one_comes() {
        let places = places(9, 8);
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(places.enter_fairly(1, LONG).await.unwrap());
        }
        assert!(places.enter_fairly(1, LONG).await.is_none(), "at once");
        // One caller alone leaves something free.
        let other = places.enter_fairly(2, NOW).await.unwrap();
        // All are taken, and nothing arrives.
        assert!(places.enter_fairly(2, NOW).await.is_none());

        let slow: Vec<_> = held.iter().map(|hold| Arc::clone(hold.place())).collect();
        for place in &slow {
            place.set_arriving(true);
        }
        let mut others = vec![other];
        while let Some(hold) = places.enter_fairly(2, NOW).await {
            others.push(hold);
        }
        assert_eq!(others.len(), 4);
        let out: Vec<_> = slow.iter().map(|place| is_out(place)).collect();
        assert_eq!(out, [true, true, true, false, false, false, false, false]);
        // Neither takes from the other now.
        assert!(places.enter_fairly(1, NOW).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_place_that_comes_back_goes_to_whoever_has_fewer() {
        let places = places(4, 4);
        let mut busy = Vec::new();
        for _ in 0..4 {
            busy.push(places.enter_fairly(1, NOW).await.unwrap());
        }
        let waiting = tokio::spawn({
            let places = Arc::clone(&places);
            async move { places.enter_fairly(2, LONG).await }
        });
        tokio::task::yield_now().await;
        busy.pop();
        assert!(
            places.enter_fairly(1, NOW).await.is_none(),
            "it is not for whoever has the most"
        );
        assert!(waiting.await.unwrap().is_some());
        assert!(places.state().waiting.is_empty());
    }
}
