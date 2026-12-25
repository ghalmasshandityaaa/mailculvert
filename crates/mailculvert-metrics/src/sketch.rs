//! Mergeable distributions of durations.

use std::time::Duration;

use hdrhistogram::{
    Histogram,
    serialization::{Deserializer, Serializer as _, V2Serializer},
};
use mailculvert_app::ports::StoreError;

/// Longer durations count as this long.
const HIGHEST: u64 = 30 * 86_400_000;
/// Two significant digits: a quantile is at most 1 percent above the exact one.
const DIGITS: u8 = 2;

/// Durations in milliseconds. All sketches have the same bounds, so any two can be added.
pub(crate) struct Sketch(Histogram<u64>);

fn corrupt<E>(_: E) -> StoreError {
    StoreError::Corrupt("sketch")
}

/// Rounded to the nearest one.
pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from((duration.as_micros() + 500) / 1000).unwrap_or(u64::MAX)
}

impl Sketch {
    pub fn new() -> Result<Self, StoreError> {
        let histogram = Histogram::new_with_bounds(1, HIGHEST, DIGITS);
        histogram.map(Self).map_err(corrupt)
    }

    pub fn record(&mut self, millis: u64, times: u64) {
        self.0.saturating_record_n(millis, times);
    }

    pub fn add(&mut self, other: &Self) -> Result<(), StoreError> {
        self.0.add(&other.0).map_err(corrupt)
    }

    pub fn clear(&mut self) {
        self.0.reset();
    }

    pub fn samples(&self) -> u64 {
        self.0.len()
    }

    pub fn quantile(&self, fraction: f64) -> u64 {
        self.0.value_at_quantile(fraction)
    }

    pub fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut bytes = Vec::with_capacity(128);
        V2Serializer::new()
            .serialize(&self.0, &mut bytes)
            .map_err(corrupt)?;
        Ok(bytes)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, StoreError> {
        let histogram = Deserializer::new().deserialize(&mut bytes);
        histogram.map(Self).map_err(corrupt)
    }
}
