//! Build-time CLI tool for packing verified payloads into `locops-installer.exe`
//! (`--pack`) and inspecting/verifying existing `LOCOPS_PKG_V1` installers (`--verify`).

use std::path::PathBuf;
use std::process::ExitCode;

use locops_installer_lib::payload::{pack_payload_into_installer, verify_and_read_manifest};

fn print_usage() {
    eprintln!(
        "Usage:\n  locops-pack-payload --pack --stub <stub.exe> --staging <dir> --version <ver> --caddy-version <ver> --output <setup.exe>\n  locops-pack-payload --verify <setup.exe>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "--verify" => {
            let Some(target) = args.get(2) else {
                print_usage();
                return ExitCode::from(2);
            };
            match verify_and_read_manifest(PathBuf::from(target).as_path()) {
                Ok((trailer, manifest)) => {
                    println!(
                        "Verified LOCOPS_PKG_V1 installer v{} (Caddy v{}, {} files, payload {} bytes @ offset {})",
                        manifest.version,
                        manifest.caddy_version,
                        manifest.files.len(),
                        trailer.payload_len,
                        trailer.payload_offset
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Verification failed: {err}");
                    ExitCode::from(1)
                }
            }
        }
        "--pack" => {
            let mut stub = None;
            let mut staging = None;
            let mut version = None;
            let mut caddy_version = None;
            let mut output = None;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--stub" => {
                        i += 1;
                        stub = args.get(i).map(PathBuf::from);
                    }
                    "--staging" => {
                        i += 1;
                        staging = args.get(i).map(PathBuf::from);
                    }
                    "--version" => {
                        i += 1;
                        version = args.get(i).cloned();
                    }
                    "--caddy-version" => {
                        i += 1;
                        caddy_version = args.get(i).cloned();
                    }
                    "--output" => {
                        i += 1;
                        output = args.get(i).map(PathBuf::from);
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        print_usage();
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }

            let (Some(stub), Some(staging), Some(version), Some(caddy_version), Some(output)) =
                (stub, staging, version, caddy_version, output)
            else {
                print_usage();
                return ExitCode::from(2);
            };

            match pack_payload_into_installer(&stub, &staging, &version, &caddy_version, &output) {
                Ok(manifest) => {
                    println!(
                        "Packed {} payload files into '{}' (v{})",
                        manifest.files.len(),
                        output.display(),
                        manifest.version
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Packing failed: {err}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
