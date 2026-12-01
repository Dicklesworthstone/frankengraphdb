//! Exact scalar arguments shared by local binding and FGP clients.
use super::{BindingControl, ControlledError, Failure};
use fgdb_types::{
    CanonicalDate, CanonicalDecimal, CanonicalDuration, CanonicalLocalDateTime, CanonicalLocalTime,
    CanonicalScalar, CanonicalScalarKind, CanonicalTime, CanonicalTimestamp, ObjectId,
};

pub(super) fn operand(raw: &str) -> Option<(CanonicalScalarKind, &str)> {
    use CanonicalScalarKind::*;
    [
        ("decimal:", Decimal),
        ("date:", Date),
        ("localtime:", LocalTime),
        ("time:", Time),
        ("localdatetime:", LocalDateTime),
        ("duration:", Duration),
        ("timestamp:", Timestamp),
    ]
    .into_iter()
    .find_map(|(prefix, kind)| raw.strip_prefix(prefix).map(|value| (kind, value)))
}

pub(super) fn parse<C>(
    kind: CanonicalScalarKind,
    value: &str,
    control: &mut BindingControl<'_, C>,
    zoned: impl FnOnce(i128, i32, &str, ObjectId) -> Result<CanonicalTimestamp, Failure>,
) -> Result<CanonicalScalar, ControlledError<Failure, C>> {
    use CanonicalScalarKind::*;
    let scalar = if kind == Timestamp {
        CanonicalScalar::Timestamp(timestamp(value, control, zoned)?)
    } else {
        control
            .numeric_token(value)
            .map_err(ControlledError::Interrupted)?;
        match kind {
            Decimal => CanonicalDecimal::parse_exact(value).map(CanonicalScalar::Decimal),
            Date => CanonicalDate::parse_iso(value)
                .ok()
                .map(CanonicalScalar::Date),
            LocalTime => CanonicalLocalTime::parse_iso(value)
                .ok()
                .map(CanonicalScalar::LocalTime),
            Time => CanonicalTime::parse_iso(value)
                .ok()
                .map(CanonicalScalar::Time),
            LocalDateTime => CanonicalLocalDateTime::parse_iso(value)
                .ok()
                .map(CanonicalScalar::LocalDateTime),
            Duration => CanonicalDuration::parse_iso(value)
                .ok()
                .map(CanonicalScalar::Duration),
            _ => None,
        }
        .ok_or_else(|| Failure::usage("invalid decimal or temporal parameter"))?
    };
    control
        .native_complete(value)
        .map_err(ControlledError::Interrupted)?;
    Ok(scalar)
}

// The local binder resolves a named zone under its pinned artifact. An FGP
// client checks the stored fields and sends the artifact identity to the
// server, where the statement binder performs the authoritative resolution.
fn timestamp<C>(
    value: &str,
    control: &mut BindingControl<'_, C>,
    zoned: impl FnOnce(i128, i32, &str, ObjectId) -> Result<CanonicalTimestamp, Failure>,
) -> Result<CanonicalTimestamp, ControlledError<Failure, C>> {
    let fields = control
        .comma_fields(value, 5)
        .map_err(ControlledError::Interrupted)?;
    if fields.len() == 1 {
        return CanonicalTimestamp::parse_offset_iso(value).ok_or_else(|| {
            Failure::usage("timestamp requires an explicit ISO date-time offset").into()
        });
    }
    if fields.len() != 4 {
        return Err(Failure::usage("timestamp requires nanos,offset,zone,tzdb-oid").into());
    }
    control
        .numeric_token(fields[0])
        .map_err(ControlledError::Interrupted)?;
    let instant = fields[0]
        .parse()
        .map_err(|_| Failure::usage("invalid timestamp nanos"))?;
    control
        .native_complete(fields[0])
        .map_err(ControlledError::Interrupted)?;
    control
        .numeric_token(fields[1])
        .map_err(ControlledError::Interrupted)?;
    let offset = fields[1]
        .parse()
        .map_err(|_| Failure::usage("invalid timestamp offset"))?;
    control
        .native_complete(fields[1])
        .map_err(ControlledError::Interrupted)?;
    let oid = fields[3];
    if oid.len() != 64 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure::usage("tzdb OID requires 64 hexadecimal characters").into());
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&oid[index * 2..index * 2 + 2], 16).map_err(Failure::usage)?;
    }
    zoned(instant, offset, fields[2], ObjectId(bytes)).map_err(ControlledError::Invalid)
}
