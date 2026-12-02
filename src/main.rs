//! Trinetra entry point (Iced fallback UI).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> iced::Result {
    trinetra_core::run_iced()
}
