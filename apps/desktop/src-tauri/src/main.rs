//! LocOps Desktop binary entry point.

// Prevents additional console window on Windows in release
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    locops_desktop_lib::run();
}
