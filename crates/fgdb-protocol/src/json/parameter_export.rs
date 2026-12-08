//! Typed parameter records consumed by `remote write --prepared-jsonl`.

use super::{argument, float_text, hex, parse_json, quote, timestamp};
use crate::body::{Body, ExecutePrepared, MAX_NAME_BYTES, MAX_PARAMETERS, PreparedExecutionMode, PreparedHandle, WireValue};

/// The limits used to read a typed JSON parameter record or a nested `json:` operand.
pub const ARGUMENT_JSON_VALUES: usize = 65_536;
pub const ARGUMENT_JSON_TOKEN_BYTES: usize = 65_536;

/// Validated output columns of a single query. The source order associates
/// aliases with values; the exported record uses canonical parameter-name order.
pub struct ParameterColumns {
    names: Vec<String>,
}

impl ParameterColumns {
    pub fn new(names: &[String]) -> Result<Self, String> {
        if names.len() > MAX_PARAMETERS || names.iter().any(|s| s.is_empty() || s.len() > MAX_NAME_BYTES) {
            return Err("export requires a bounded, nonempty parameter name for each column".into());
        }
        let unique = names.iter().collect::<std::collections::BTreeSet<_>>();
        if unique.len() != names.len() {
            return Err("export requires unique column names; alias the projected expressions".into());
        }
        Ok(Self { names: names.to_vec() })
    }

    /// Encode one physical record without its LF. Both the JSON input and the
    /// eventual prepared execute must fit the supplied frame limit.
    pub fn record(&self, row: Vec<WireValue>, frame_limit: usize) -> Result<String, String> {
        if self.names.len() != row.len() {
            return Err("export row width differs from its columns".into());
        }
        let mut parameters = self.names.iter().cloned().zip(row).collect::<Vec<_>>();
        parameters.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        // Validate canonical maps, nesting and the full write frame before
        // walking an SDK caller's values or growing the JSON representation.
        let prepared = ExecutePrepared {
            handle: PreparedHandle([1; 16]),
            mode: PreparedExecutionMode::Write,
            parameters,
        };
        let bytes = prepared.encode().map_err(|e| e.to_string())?.len();
        if bytes > frame_limit.saturating_sub(crate::MAX_HEADER_LEN) {
            return Err("export record exceeds the prepared execution frame limit".into());
        }
        let mut line = String::from("{");
        for (index, (name, value)) in prepared.parameters.iter().enumerate() {
            let typed = typed_operand(value).map_err(|e| format!("column {name:?}: {e}"))?;
            if typed.len() > ARGUMENT_JSON_TOKEN_BYTES {
                return Err(format!("column {name:?} exceeds the typed JSON token limit"));
            }
            if index != 0 {
                line.push(',');
            }
            line.push_str(&quote(name));
            line.push(':');
            line.push_str(&quote(&typed));
            if line.len() >= frame_limit {
                return Err("export record exceeds the JSONL byte limit".into());
            }
        }
        line.push('}');
        Ok(line)
    }
}

fn typed_operand(value: &WireValue) -> Result<String, String> {
    Ok(match value {
        WireValue::Null => "null".into(),
        WireValue::Bool(v) => format!("bool:{v}"),
        WireValue::Int(v) => format!("int:{v}"),
        WireValue::Count(v) => format!("uint:{v}"),
        WireValue::Float(v) if v.is_finite() => format!("float:{v}"),
        WireValue::Text(v) => format!("text:{v}"),
        WireValue::Bytes(v) => format!("bytes:{}", hex(v)),
        value => {
            let json = argument_text(value)?;
            if json.len() + "json:".len() > ARGUMENT_JSON_TOKEN_BYTES {
                return Err("typed JSON operand exceeds the input token limit".into());
            }
            // Also enforce the input parser's nesting and typed-tag admission.
            let parsed = parse_json(&json, ARGUMENT_JSON_VALUES, ARGUMENT_JSON_TOKEN_BYTES)?;
            argument(&parsed)?;
            format!("json:{json}")
        }
    })
}

fn argument_text(value: &WireValue) -> Result<String, String> {
    fn tag(name: &str, text: String) -> String {
        format!(r#"{{"${name}":{text}}}"#)
    }
    Ok(match value {
        WireValue::Null => "null".into(),
        WireValue::Bool(v) => v.to_string(),
        WireValue::Int(v) => v.to_string(),
        WireValue::Float(v) if v.is_finite() => {
            let mut text = float_text(*v);
            if !text.contains(['.', 'e', 'E']) {
                text.push_str(".0");
            }
            text
        }
        WireValue::Text(v) => quote(v),
        WireValue::Count(v) => tag("uint64", quote(&v.to_string())),
        WireValue::Bytes(v) => tag("bytes", quote(&hex(v))),
        WireValue::Decimal(v) => tag("decimal", quote(v)),
        WireValue::Date(v) => tag("date", quote(v)),
        WireValue::LocalTime(v) => tag("localtime", quote(v)),
        WireValue::Time(v) => tag("time", quote(v)),
        WireValue::LocalDateTime(v) => tag("localdatetime", quote(v)),
        WireValue::Duration(v) => tag("duration", quote(v)),
        WireValue::Timestamp(v) => tag("timestamp", timestamp(v)),
        WireValue::List(items) => {
            let values = items.iter().map(argument_text).collect::<Result<Vec<_>, _>>()?;
            format!("[{}]", values.join(","))
        }
        WireValue::Map(entries) => {
            if matches!(entries.as_slice(), [(name, _)] if name.starts_with('$')) {
                return Err("a single map key starting with $ is reserved for typed arguments".into());
            }
            let fields = entries.iter().map(|(key, v)| {
                Ok(format!("{}:{}", quote(key), argument_text(v)?))
            }).collect::<Result<Vec<_>, String>>()?;
            format!("{{{}}}", fields.join(","))
        }
        WireValue::Float(_) => return Err("nonfinite floats cannot be bound as parameters".into()),
        WireValue::Vertex(_) | WireValue::Edge(_) | WireValue::Vertices(_) | WireValue::Edges(_) | WireValue::Path { .. } => {
            return Err("graph identities cannot be rebound; project transferable properties".into());
        }
        WireValue::WideInt(_) | WireValue::Average { .. } => {
            return Err("this aggregate result has no lossless parameter representation".into());
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::{WireTimestamp, WireZone};
    use crate::json::Json;

    #[test]
    fn mixed_result_restores_exact_typed_parameters_including_nested_float_domain() {
        let stamp = WireValue::Timestamp(WireTimestamp {
            instant_utc_nanos: -1, utc_offset_seconds: 1,
            zone: Some(WireZone { identifier: "Test/Zone".into(), tzdb_oid: [0x77; 32] }),
        });
        let nested = WireValue::List(vec![
            WireValue::Int(1), WireValue::Float(1.0), WireValue::Float(-0.0),
            WireValue::Count(u64::MAX), WireValue::Bytes(vec![0, 255]),
            WireValue::Decimal("1.20".into()), WireValue::Duration("PT2S".into()), stamp,
            WireValue::Map(vec![("name".into(), WireValue::Text("line\nnext".into()))]),
        ]);
        let columns = ParameterColumns::new(&["z".into(), "a".into()]).unwrap();
        let line = columns.record(vec![WireValue::Text("Ada\nL.".into()), nested.clone()], 1 << 20).unwrap();
        assert!(!line.contains('\n'));
        let Json::Object(fields) = parse_json(&line, 65536, 65536).unwrap() else { panic!() };
        assert_eq!(fields["z"], Json::String("text:Ada\nL.".into()));
        let Json::String(typed) = &fields["a"] else { panic!() };
        let decoded = argument(&parse_json(typed.strip_prefix("json:").unwrap(), 65536, 65536).unwrap()).unwrap();
        assert_eq!(decoded, nested);
        let WireValue::List(values) = decoded else { panic!() };
        let WireValue::Float(n) = values[2] else { panic!() };
        assert!(n.is_sign_negative());
    }

    #[test]
    fn ambiguous_columns_unsupported_cells_and_input_overflow_are_refused() {
        assert!(ParameterColumns::new(&["one".into(), "one".into()]).is_err());
        assert!(ParameterColumns::new(&[String::new()]).is_err());
        let cols = ParameterColumns::new(&["x".into()]).unwrap();
        assert!(cols.record(vec![], 1 << 20).is_err());
        for v in [
            WireValue::Vertex(17), WireValue::List(vec![WireValue::Edge(3)]),
            WireValue::Float(f64::INFINITY), WireValue::WideInt(2),
            WireValue::Map(vec![("$decimal".into(), WireValue::Text("1.20".into()))]),
            WireValue::Text("a".repeat(ARGUMENT_JSON_TOKEN_BYTES)),
        ] {
            assert!(cols.record(vec![v], 1 << 20).is_err());
        }
        assert!(cols.record(vec![WireValue::Null], crate::MAX_HEADER_LEN).is_err());
    }
}
