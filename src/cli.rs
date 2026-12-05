use std::path::PathBuf;

use crate::daemon;
use clap::{Parser, Subcommand};

#[derive(Subcommand)]
pub enum Commands {
    Daemon {
        /// Path to the keepassxc db
        database_path: PathBuf,

        /// Path to the keepassxc keyfile
        keyfile_path: Option<PathBuf>,
    },
    Show {
        #[arg(short, long, action = clap::ArgAction::SetTrue)]
        include_private: bool,
    },
    Stop {},
}

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

impl Cli {
    pub fn run(self) {
        match self.command {
            Commands::Daemon {
                database_path,
                keyfile_path,
            } => daemon::run(database_path, keyfile_path),
            Commands::Show { include_private } => daemon::trigger(include_private),
            Commands::Stop {} => daemon::stop(),
        }
    }
}
