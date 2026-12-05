use std::path::PathBuf;

pub struct DbSettings {
    pub db_path: PathBuf,
    pub key_file_path: Option<PathBuf>,
}
