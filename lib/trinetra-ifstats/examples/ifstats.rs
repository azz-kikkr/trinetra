//! Lists interface counters (validation aid): `cargo run -p trinetra-ifstats --example ifstats`
fn main() {
    println!("boot_time={:?}", trinetra_ifstats::boot_time());
    for i in trinetra_ifstats::sample().unwrap_or_default() {
        println!("{:<9} {:<4} rx={:<14} tx={:<14} {:<28} {} [{}]", i.kind.as_str(), if i.up { "up" } else { "down" }, i.rx_bytes, i.tx_bytes, i.name, i.description, i.id);
    }
}
