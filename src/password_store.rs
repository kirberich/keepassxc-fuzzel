use std::fs::File;
use std::{path::PathBuf, time::SystemTime};

use keepass::db::DatabaseOpenError;
use keepass::error::DatabaseKeyError;
use keepass::{Database, DatabaseKey};
use std::{io::Error, path::Path};
use zeroize::Zeroize;

mod attribute;
mod entry;
mod errors;
mod keepassxc;
mod settings;
mod totp;

pub use attribute::{Attribute, FieldKind};
pub use entry::Entry;
pub use errors::UnlockError;
pub use settings::DbSettings;

fn file_modified_time(path: &Path) -> Result<SystemTime, Error> {
    std::fs::metadata(path)?.modified()
}

pub struct PasswordStore {
    db_path: PathBuf,
    key_file: Option<PathBuf>,
    password: String,
    entries: Vec<Entry>,
    modified_time: SystemTime,
}

impl Drop for PasswordStore {
    fn drop(&mut self) {
        self.password.zeroize();
        self.entries.zeroize();
    }
}

impl PasswordStore {
    pub fn new(
        db_path: PathBuf,
        key_file: Option<PathBuf>,
        password: String,
    ) -> Result<Self, UnlockError> {
        let modified_time = SystemTime::now();

        let mut instance = PasswordStore {
            db_path,
            key_file,
            password,
            entries: vec![],
            modified_time,
        };

        instance.load_entries()?;

        Ok(instance)
    }

    pub fn load_entries(&mut self) -> Result<(), UnlockError> {
        let mut key = DatabaseKey::new().with_password(&self.password);

        if let Some(key_file) = &self.key_file {
            let mut file = File::open(key_file)?;

            key = key.with_keyfile(&mut file)?;
        }

        let mut db_file = File::open(&self.db_path)?;

        let database = match Database::open(&mut db_file, key) {
            Ok(database) => database,
            Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))
            | Err(DatabaseOpenError::Cryptography(_)) => {
                return Err(UnlockError::WrongPassword(
                    "incorrect master password".to_string(),
                ));
            }
            Err(error) => return Err(UnlockError::DatabaseError(error)),
        };

        self.entries = keepassxc::get_entries(&database.root(), "", true, true);
        Ok(())
    }

    pub fn visible_entries(&self, include_private: bool) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|entry| include_private || !entry.private)
            .collect()
    }

    /// Reload if the database file changed since it was last read.
    pub fn ensure_fresh(&mut self) -> Result<(), UnlockError> {
        let current = file_modified_time(&self.db_path)?;
        if current == self.modified_time {
            return Ok(());
        }
        self.load_entries()?;
        self.modified_time = current;
        Ok(())
    }
}
