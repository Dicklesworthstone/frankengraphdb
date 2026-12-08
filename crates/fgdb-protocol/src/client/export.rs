//! Stream one read as typed JSONL parameter records.

use super::{CLIENT_MAX_FRAME, Client, ClientError, Cx, ExecuteMode, Outcome, WireValue};
use crate::json::ParameterColumns;
use std::io::{self, Write};
use std::sync::Mutex;

/// Returned only after the read terminal and the output flush both succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportedRows {
    pub seq: u64,
    pub count: u64,
}

#[derive(Debug)]
pub enum ExportError {
    Client(ClientError),
    Parameter(String),
    Output(io::Error),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Client(error) => error.fmt(f),
            Self::Parameter(message) => f.write_str(message),
            Self::Output(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ExportError {}

impl Client {
    /// Send one read on the selected database and write one typed parameter
    /// object per row. A sink may contain a prefix on error. Publish a file
    /// only after this method succeeds. Delivery retains at most one frame
    /// and encoded record; server execution follows the chosen read mode.
    pub async fn export_jsonl(
        &mut self,
        cx: &Cx,
        mode: ExecuteMode,
        statement: &str,
        parameters: Vec<(String, WireValue)>,
        out: &mut impl Write,
    ) -> Result<ExportedRows, ExportError> {
        if !matches!(mode, ExecuteMode::Read | ExecuteMode::ReadStream | ExecuteMode::ReadOrdered) {
            return Err(ExportError::Parameter("JSONL export requires a read mode".into()));
        }
        const REJECTED: &str = "JSONL export callback refused a record";
        let columns = Mutex::new(None);
        let mut count = 0u64;
        let sink_error = Mutex::new(None);
        let capture = |error| {
            *sink_error.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
            // Callback errors drive the usual cancel-and-drain path. Preserve
            // the original sink or data error separately for the caller.
            ClientError::Protocol(REJECTED)
        };
        let result = self.execute_streaming(cx, mode, statement, parameters,
            |names| {
                let schema = ParameterColumns::new(names).map_err(|e| capture(ExportError::Parameter(e)))?;
                *columns.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(schema);
                Ok(())
            },
            |row| {
                let schema = columns.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let record = schema.as_ref().ok_or(ClientError::Protocol("export row before columns"))?
                    .record(row, CLIENT_MAX_FRAME as usize)
                    .map_err(|e| capture(ExportError::Parameter(format!("export row {}: {e}", count.saturating_add(1)))))?;
                let next = count.checked_add(1).ok_or(ClientError::Protocol("export count overflow"))?;
                out.write_all(record.as_bytes()).and_then(|()| out.write_all(b"\n"))
                    .map_err(|e| capture(ExportError::Output(e)))?;
                count = next;
                Ok(())
            }
        ).await;
        if matches!(result, Err(ClientError::Protocol(REJECTED)))
            && let Some(error) = sink_error.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner) {
            return Err(error);
        }
        let Outcome::Rows { seq } = result.map_err(ExportError::Client)? else {
            return Err(ExportError::Client(ClientError::Protocol("export expected a read terminal")));
        };
        out.flush().map_err(ExportError::Output)?;
        Ok(ExportedRows { seq, count })
    }
}
