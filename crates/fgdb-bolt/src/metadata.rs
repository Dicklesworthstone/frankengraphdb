//! Versioned options supplied by Bolt drivers during HELLO, BEGIN and RUN.

use crate::message::Version;
use crate::packstream::{Value, get};

/// Validate the driver's identity before completing HELLO.
pub fn validate_hello(version: Version, extra: &[(String, Value)]) -> Result<(), &'static str> {
    validate_notifications(version, extra)?;
    if version >= Version::V5_3 {
        let agent = get(extra, "bolt_agent")
            .and_then(Value::as_map)
            .ok_or("HELLO requires a bolt_agent dictionary")?;
        if !matches!(get(agent, "product"), Some(Value::String(name)) if !name.is_empty()) {
            return Err("bolt_agent requires a nonempty product string");
        }
        for field in ["platform", "language", "language_details"] {
            if !matches!(
                get(agent, field),
                None | Some(Value::Null | Value::String(_))
            ) {
                return Err("optional bolt_agent fields must be strings or null");
            }
        }
    }
    Ok(())
}

/// This profile emits no advisory notifications. Accept a valid filter at
/// each protocol scope without retaining request data or muting failures.
pub fn validate_notifications(version: Version, extra: &[(String, Value)]) -> Result<(), &'static str> {
    if version < Version::V5_2 {
        return Ok(());
    }
    match get(extra, "notifications_minimum_severity") {
        None | Some(Value::Null) => {}
        Some(Value::String(level)) if matches!(level.as_str(), "OFF" | "WARNING" | "INFORMATION") => {}
        _ => return Err("invalid notifications_minimum_severity"),
    }
    match get(extra, "notifications_disabled_categories") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::List(categories)) if categories.iter().all(|category| matches!(category.as_str(),
            Some("HINT" | "UNRECOGNIZED" | "UNSUPPORTED" | "PERFORMANCE" | "DEPRECATION" | "GENERIC"
                 | "SECURITY" | "TOPOLOGY" | "SCHEMA"))) => Ok(()),
        _ => Err("invalid notifications_disabled_categories"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_agent_and_notification_options_follow_the_negotiated_version() {
        let options = |key: &str, value| vec![(key.to_owned(), value)];
        assert!(validate_hello(Version::V5_2, &[]).is_ok());
        for version in [Version::V5_3, Version::V5_4] {
            for bad in [Value::Null, Value::Map(Vec::new()), Value::Map(options("product", Value::Int(1)))] {
                assert!(validate_hello(version, &options("bolt_agent", bad)).is_err());
            }
            let mut agent = options("product", Value::string("driver/1"));
            agent.push(("language".into(), Value::Null));
            agent.push(("platform".into(), Value::string("linux")));
            assert!(validate_hello(version, &options("bolt_agent", Value::Map(agent.clone()))).is_ok());
            agent.push(("language_details".into(), Value::Bool(false)));
            assert!(validate_hello(version, &options("bolt_agent", Value::Map(agent))).is_err());
        }
        for version in [Version::V5_2, Version::V5_3, Version::V5_4] {
            let levels = "notifications_minimum_severity";
            for valid in [Value::Null, Value::string("WARNING"), Value::string("OFF"), Value::string("INFORMATION")] {
                assert!(validate_notifications(version, &options(levels, valid)).is_ok());
            }
            assert!(validate_notifications(version, &options(levels, Value::string("NONE"))).is_err());
            let categories = "notifications_disabled_categories";
            for valid in [Value::Null, Value::List(vec![]), Value::List(vec![Value::string("HINT"), Value::string("DEPRECATION")])] {
                assert!(validate_notifications(version, &options(categories, valid)).is_ok());
            }
            for bad in [Value::Int(1), Value::List(vec![Value::Null]), Value::List(vec![Value::string("invalid")])] {
                assert!(validate_notifications(version, &options(categories, bad)).is_err());
            }
        }
    }
}
