use clap::Parser;

mod cli;
mod daemon;
mod password_store;
mod picker;
mod ui;
mod utils;

pub fn run() {
    cli::Cli::parse().run();
}
