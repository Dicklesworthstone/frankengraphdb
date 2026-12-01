//! Trusted-host online history backups using Chronicle's existing archive.

use crate::{MaintenanceError, Served, Server, recovery};
use asupersync::Cx;
use fgdb::HistoryBackupSource;
use fgdb_types::{MarkerRef, PurposeContexts};
use std::path::Path;

pub use fgdb::HistoryBackup;

/// An admitted online backup failed before returning its completion receipt.
#[derive(Debug)]
pub enum BackupError {
    Admission(MaintenanceError),
    History(fgdb::HistoryBackupError),
}

impl core::fmt::Display for BackupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Admission(error) => write!(f, "history backup admission: {error}"),
            Self::History(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for BackupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error),
            Self::History(error) => Some(error),
        }
    }
}

/// Keep the source owner alive while archive I/O runs without the graph lock.
/// The operation prevents drain/recovery from retiring the admitted owner.
struct CapturedBackup<'a> {
    source: HistoryBackupSource,
    served: &'a Served,
    generation: recovery::Generation,
    _operation: recovery::Operation,
}

impl CapturedBackup<'_> {
    async fn publish(self, cx: &Cx, destination: &Path) -> Result<HistoryBackup, BackupError> {
        cx.checkpoint()
            .map_err(|_| BackupError::Admission(MaintenanceError::Interrupted))?;
        self.generation
            .check()
            .map_err(|_| BackupError::Admission(MaintenanceError::unavailable(cx, self.served)))?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let receipt = match self.source.backup_to(&contexts.commit(), destination).await {
            Ok(receipt) => receipt,
            Err(error) => {
                if error.requires_source_recovery() {
                    // Synchronous invalidation precedes returning or another
                    // await. Cancellation cannot discard known source loss.
                    self.served.db.history_verification_failed(&self.generation);
                }
                return Err(BackupError::History(error));
            }
        };
        cx.checkpoint()
            .map_err(|_| BackupError::Admission(MaintenanceError::Interrupted))?;
        self.generation
            .check()
            .map_err(|_| BackupError::Admission(MaintenanceError::unavailable(cx, self.served)))?;
        Ok(receipt)
    }
}

impl Server {
    /// Archive a served database's exact current recorded branch revision.
    ///
    /// This trusted-host operation uses the ordinary maintenance lifecycle
    /// admission, then releases the graph lock after capturing its cut. Reads
    /// and writes can continue during authentication and destination I/O;
    /// drain/recovery retain the source owner until this operation finishes.
    ///
    /// The caller chooses a new directory below an existing trusted parent,
    /// outside the source database. No remote request may supply this path.
    /// The archive contains the original committed markers, authenticated
    /// native capsules and referenced schema/catalog closure through the
    /// returned marker. Keys remain separately managed; the plan's complete
    /// authority-bearing backup/restore manifest is not constructed here.
    ///
    /// Origin or an unrecorded branch head refuses. Success follows copied
    /// content readback, archive publication and independent destination
    /// recovery at the exact graph/catalog cut. Failure or cancellation may leave a
    /// partial or complete destination without a receipt. Destination failures
    /// leave the source usable. Proven missing or invalid source history fences
    /// the served generation and requests its normal authoritative recovery,
    /// including configured capsule donors. Inspect an incomplete destination
    /// independently or use a new destination.
    pub async fn backup_database(
        &self,
        cx: &Cx,
        name: &str,
        destination: &Path,
    ) -> Result<HistoryBackup, BackupError> {
        self.capture_database_backup(cx, name, None)
            .await?
            .publish(cx, destination)
            .await
    }

    /// Archive a specific published branch revision of a running database.
    ///
    /// A trusted host can use a previously recorded marker after the writer
    /// has advanced. Admission validates both its sequence and object identity
    /// before creating the destination. The archive uses the same recovery,
    /// destination checks and independent reopen as [`Self::backup_database`].
    pub async fn backup_database_at(
        &self,
        cx: &Cx,
        name: &str,
        marker: MarkerRef,
        destination: &Path,
    ) -> Result<HistoryBackup, BackupError> {
        self.capture_database_backup(cx, name, Some(marker))
            .await?
            .publish(cx, destination)
            .await
    }

    async fn capture_database_backup(
        &self,
        cx: &Cx,
        name: &str,
        marker: Option<MarkerRef>,
    ) -> Result<CapturedBackup<'_>, BackupError> {
        let (served, operation) = self
            .maintenance_admission(cx, name)
            .map_err(BackupError::Admission)?;
        let database = served
            .db
            .read(cx)
            .await
            .map_err(|_| BackupError::Admission(MaintenanceError::unavailable(cx, served)))?;
        let generation = database.generation();
        let source = match marker {
            Some(marker) => database.capture_history_backup_at(marker),
            None => database.capture_history_backup(),
        }
        .map_err(BackupError::History)?;
        drop(database);
        Ok(CapturedBackup {
            source,
            served,
            generation,
            _operation: operation,
        })
    }
}

#[cfg(test)]
mod tests;
