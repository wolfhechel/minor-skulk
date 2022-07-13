use chrono::{DateTime, TimeZone};
use rocket::serde::json::Json;
use serde::{Deserialize, Serialize, Serializer};

pub(crate) mod auth;
pub(crate) mod oauth;
pub(crate) mod profile;

pub fn serialize_dt<S, TZ>(dt: &DateTime<TZ>, ser: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    TZ: TimeZone,
{
    ser.serialize_i64(dt.timestamp())
}

pub fn serialize_dt_opt<S, TZ>(dt: &Option<DateTime<TZ>>, ser: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    TZ: TimeZone,
{
    match dt {
        Some(dt) => serialize_dt(dt, ser),
        None => ser.serialize_unit(),
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

pub const EMPTY: Json<Empty> = Json(Empty {});
