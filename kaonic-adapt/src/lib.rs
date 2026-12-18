//! Adaptive radio: adjusts a band's busy threshold, TX power and receiver to its channel and
//! neighbours, within what the admin configured.
//!
//! Everything here is pure: the hub feeds [`Band::observe`] a [`Sample`] every couple of
//! seconds, writes [`Band::targets`] to the driver and records every [`Decision`]. Nothing of
//! the state is saved; a restart begins again from the configured values.

mod band;
mod noise;
pub mod settings;

pub use band::{IDLE_AFTER, Band, Configured, Decision, Inputs, Neighbour, Outcome, Part, Reason, Report, Sample, Targets};
pub use settings::{CcaSettings, PowerSettings, Settings};
