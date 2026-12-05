use std::fmt;

use keepass::db::DatabaseOpenError;

#[derive(Debug)]
pub enum UnlockError {
    WrongPassword(String),
    FileError(std::io::Error),
    DatabaseError(DatabaseOpenError),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            UnlockError::WrongPassword(message) => message,
            UnlockError::FileError(io_error) => &io_error.to_string(),
            UnlockError::DatabaseError(db_error) => &db_error.to_string(),
        };
        f.write_str(message)
    }
}

impl From<std::io::Error> for UnlockError {
    fn from(err: std::io::Error) -> Self {
        Self::FileError(err)
    }
}
