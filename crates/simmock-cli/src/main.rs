//! Command-line interface and isolated load-test worker for SimMock.

use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "simmock-cli", about = "SimMock core CLI and load-test worker")]
struct Cli {
    /// Print wired workspace crate names and exit.
    #[arg(long)]
    info: bool,
}

fn format_workspace_info() -> String {
    format!(
        "simmock-cli -> ({}, {})",
        simmock_protocol::crate_name(),
        simmock_runner::crate_name()
    )
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!("{}", format_workspace_info());
    }
}

#[cfg(test)]
mod tests {
    use super::format_workspace_info;

    #[test]
    fn formats_upstream_crate_info() {
        assert_eq!(
            format_workspace_info(),
            "simmock-cli -> (simmock-protocol, simmock-runner)"
        );
    }
}
