//! new4ctl: verify New4 receipt chains and prove a mesh of Realmdoor gateways.

mod chain;
mod mesh;
mod nodes;
mod transport;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "new4ctl", version, about = "New4 control: receipt chains and mesh proof")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a receipts.jsonl hash chain (same check and output as verify-receipts.mjs).
    Verify { file: PathBuf },
    /// Talk to every node in a nodes file.
    Mesh {
        #[command(subcommand)]
        cmd: MeshCmd,
    },
}

#[derive(Subcommand)]
enum MeshCmd {
    /// One new4_node call per node; prints a table. Exit 1 if any node is unreachable.
    Status {
        #[arg(long)]
        nodes: PathBuf,
    },
    /// Run one fresh operation per node and prove its receipt. Exit 1 on any FAIL.
    Prove {
        #[arg(long)]
        nodes: PathBuf,
        /// Write each node's boot id and chain head here after the run.
        #[arg(long)]
        save: Option<PathBuf>,
        /// Compare with a file written by --save: the chain must continue from it.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Comma-separated nodes that must show a new boot id since the baseline.
        #[arg(long, value_delimiter = ',')]
        expect_restart: Vec<String>,
    },
}

fn load_nodes(p: &Path) -> Result<nodes::Nodes, ExitCode> {
    nodes::load(p).map_err(|e| {
        eprintln!("new4ctl: {e}");
        ExitCode::from(2)
    })
}

fn run() -> Result<ExitCode, ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Verify { file } => {
            let text = std::fs::read_to_string(&file).map_err(|e| {
                eprintln!("new4ctl: {}: {e}", file.display());
                ExitCode::from(2)
            })?;
            let r = chain::verify_text(&text);
            println!("{}", serde_json::to_string(&r).expect("report serialises"));
            Ok(if r.ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Cmd::Mesh { cmd: MeshCmd::Status { nodes } } => {
            let n = load_nodes(&nodes)?;
            Ok(if mesh::status(&n) { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Cmd::Mesh { cmd: MeshCmd::Prove { nodes, save, baseline, expect_restart } } => {
            let n = load_nodes(&nodes)?;
            for name in &expect_restart {
                if !n.list.iter().any(|x| &x.name == name) {
                    eprintln!("new4ctl: --expect-restart names unknown node '{name}'");
                    return Err(ExitCode::from(2));
                }
            }
            let baseline = match baseline {
                None => None,
                Some(p) => {
                    let v: Value = std::fs::read_to_string(&p)
                        .map_err(|e| e.to_string())
                        .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
                        .map_err(|e| {
                            eprintln!("new4ctl: baseline {}: {e}", p.display());
                            ExitCode::from(2)
                        })?;
                    let m: BTreeMap<String, Value> = v["nodes"].as_object().map(|o| o.clone().into_iter().collect()).unwrap_or_default();
                    Some(m)
                }
            };
            let (ok, saved) = mesh::prove(&n, &mesh::Opts { baseline, expect_restart });
            if let Some(p) = save {
                let body = json!({"schema": "new4ctl.baseline/1", "nodes": saved});
                if let Err(e) = std::fs::write(&p, format!("{body:#}\n")) {
                    eprintln!("new4ctl: cannot write {}: {e}", p.display());
                    return Err(ExitCode::from(2));
                }
            }
            Ok(if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|c| c)
}
