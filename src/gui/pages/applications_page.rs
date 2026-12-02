//! Application-centric view (Trinetra).
//!
//! Built only from data Sniffnet already collects: `ProgramLookup` per-program totals and the
//! per-connection map in `InfoTraffic`. Traffic whose owning process could not be resolved is
//! shown as "Unattributed" — it is never guessed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use iced::widget::scrollable::Direction;
use iced::widget::{Column, Container, Row, Scrollable, Space, Text, button};
use iced::{Alignment, Element, Length, Padding};

use crate::gui::components::tab::get_pages_tabs;
use crate::gui::components::types::my_modal::MyModal;
use crate::gui::pages::overview_page::item_bar;
use crate::gui::styles::button::ButtonType;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::rule::RuleType;
use crate::gui::styles::scrollbar::ScrollbarType;
use crate::gui::styles::style_constants::{FONT_SIZE_FOOTER, FONT_SIZE_TITLE};
use crate::gui::styles::text::TextType;
use crate::gui::types::message::Message;
use crate::networking::attribution::{CollectorStatus, Confidence};
use crate::networking::types::address_port_pair::AddressPortPair;
use crate::networking::types::data_info::DataInfo;
use crate::networking::types::data_representation::DataRepr;
use crate::networking::types::info_address_port_pair::InfoAddressPortPair;
use crate::networking::types::program::Program;
use crate::networking::types::traffic_direction::TrafficDirection;
use crate::report::types::search_parameters::SearchParameters;
use crate::utils::formatted_strings::clip_text;
use crate::{RunningPage, Sniffer, StyleType};

/// A connection counts as active if it carried traffic within this window.
const ACTIVE_WINDOW: Duration = Duration::from_secs(10);
/// Maximum rows rendered per list (keeps the view cheap).
const MAX_ROWS: usize = 200;

/// Per-application statistics derived from the connection map.
#[derive(Default)]
struct AppStats {
    connections: usize,
    active_connections: usize,
    endpoints: BTreeMap<IpAddr, u128>,
    remote_ports: BTreeMap<u16, u128>,
    protocols: BTreeSet<String>,
    confirmed: usize,
    inferred: usize,
    pids: BTreeSet<u32>,
}

impl AppStats {
    fn attribution_summary(&self) -> String {
        let unknown = self.connections - self.confirmed - self.inferred;
        format!("✓{} ~{} ?{}", self.confirmed, self.inferred, unknown)
    }
}

/// Remote side of a connection, as seen from this host.
fn remote(key: &AddressPortPair, val: &InfoAddressPortPair) -> (IpAddr, Option<u16>) {
    match val.traffic_direction {
        TrafficDirection::Outgoing => (key.dst_ip, key.dst_port),
        TrafficDirection::Incoming => (key.src_ip, key.src_port),
    }
}

fn local_port(key: &AddressPortPair, val: &InfoAddressPortPair) -> Option<u16> {
    match val.traffic_direction {
        TrafficDirection::Outgoing => key.src_port,
        TrafficDirection::Incoming => key.dst_port,
    }
}

fn collect_stats(sniffer: &Sniffer) -> HashMap<&Program, AppStats> {
    let mut stats: HashMap<&Program, AppStats> = HashMap::new();
    for (key, val) in &sniffer.info_traffic.map {
        let s = stats.entry(&val.program).or_default();
        s.connections += 1;
        if val.final_instant.elapsed() < ACTIVE_WINDOW {
            s.active_connections += 1;
        }
        let (ip, port) = remote(key, val);
        *s.endpoints.entry(ip).or_default() += val.bytes;
        if let Some(port) = port {
            *s.remote_ports.entry(port).or_default() += val.bytes;
        }
        s.protocols.insert(key.protocol.to_string());
        match val.attribution.confidence {
            Confidence::Confirmed => s.confirmed += 1,
            Confidence::Inferred => s.inferred += 1,
            Confidence::Unknown => {}
        }
        s.pids.extend(val.attribution.pid);
    }
    stats
}

/// Computes the body of the applications page
pub fn applications_page(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let language = sniffer.conf.settings.language;
    let tabs = get_pages_tabs(
        RunningPage::Applications,
        language,
        sniffer.unread_notifications,
    );

    let body: Element<Message, StyleType> = match sniffer.program_lookup.as_ref() {
        None => Container::new(Text::new(
            "Process attribution is unavailable for this capture source \
             (PCAP import, IPFIX, or traffic not terminating on this host).",
        ))
        .center(Length::Fill)
        .into(),
        Some(program_lookup) => {
            let stats = collect_stats(sniffer);
            let collector = match &program_lookup.collector_status {
                CollectorStatus::Active(name) => format!(
                    "Attribution: {name} active — ✓ confirmed (kernel socket event: endpoints, \
                     time, PID) · ~ inferred (port table) · ? unknown"
                ),
                CollectorStatus::Unavailable(why) => format!(
                    "Attribution: kernel collector unavailable ({why}) — port-table fallback only: \
                     ~ inferred · ? unknown"
                ),
            };
            Column::new()
                .padding(10)
                .spacing(10)
                .push(
                    Text::new(collector)
                        .size(FONT_SIZE_FOOTER)
                        .class(TextType::Dimmed),
                )
                .push(apps_table(sniffer, program_lookup.programs(), &stats))
                .push(app_details(sniffer, &stats))
                .into()
        }
    };

    Container::new(Column::new().push(tabs).push(body)).height(Length::Fill)
}

fn rate_text<'a>(data: &DataInfo) -> Text<'a, StyleType> {
    let rate = DataRepr::bytes(true);
    Text::new(format!(
        "↓ {}   ↑ {}",
        rate.formatted_string(data.incoming_data(rate)),
        rate.formatted_string(data.outgoing_data(rate)),
    ))
}

fn apps_table<'a>(
    sniffer: &'a Sniffer,
    programs: &'a HashMap<Program, DataInfo>,
    stats: &HashMap<&Program, AppStats>,
) -> Container<'a, Message, StyleType> {
    let data_repr = sniffer.conf.data_repr;
    let program_lookup = sniffer.program_lookup.as_ref();

    let mut sorted: Vec<(&Program, &DataInfo)> = programs.iter().collect();
    sorted.sort_by_key(|(_, d)| std::cmp::Reverse(d.tot_data(data_repr)));
    let max = sorted.first().map_or_else(DataInfo::default, |(_, d)| **d);

    let header = Row::new()
        .padding(Padding::new(0.0).left(10).right(25))
        .spacing(10)
        .push(Text::new("Application").width(Length::FillPortion(4)))
        .push(Text::new("Current rate").width(230))
        .push(Text::new("Conns (active)").width(120))
        .push(Text::new("Endpoints").width(90))
        .push(Text::new("Protocols").width(140))
        .push(Text::new("Attribution").width(130));

    let mut rows = Column::new().padding(Padding::ZERO.right(15));
    for (program, data) in sorted.into_iter().take(MAX_ROWS) {
        let s = stats.get(program);
        let icon =
            program_lookup.map(|pl| pl.picon_tooltip(program.icon_key(), program.path(), 1.0));
        let selected = sniffer.selected_application.as_ref() == Some(program);
        let row = Row::new()
            .spacing(10)
            .align_y(Alignment::Center)
            .push(
                Container::new(item_bar(icon, program.label(), data, data_repr, max))
                    .width(Length::FillPortion(4)),
            )
            .push(rate_text(data).width(230))
            .push(
                Text::new(s.map_or_else(String::new, |s| {
                    format!("{} ({})", s.connections, s.active_connections)
                }))
                .width(120),
            )
            .push(Text::new(s.map_or(0, |s| s.endpoints.len()).to_string()).width(90))
            .push(
                Text::new(s.map_or_else(String::new, |s| {
                    s.protocols.iter().cloned().collect::<Vec<_>>().join(" ")
                }))
                .width(140),
            )
            .push(Text::new(s.map_or_else(String::new, AppStats::attribution_summary)).width(130));
        rows = rows.push(
            button(row)
                .padding(5)
                .on_press(Message::SelectApplication(program.clone()))
                .class(if selected {
                    ButtonType::BorderedRoundSelected
                } else {
                    ButtonType::Neutral
                }),
        );
    }

    Container::new(
        Column::new()
            .push(header.height(30).align_y(Alignment::Center))
            .push(RuleType::Standard.horizontal(5))
            .push(
                Scrollable::with_direction(rows, Direction::Vertical(ScrollbarType::properties()))
                    .height(Length::Fill),
            ),
    )
    .padding(8)
    .height(Length::FillPortion(1))
    .class(ContainerType::BorderedRound)
}

fn list_panel(title: &str, items: Vec<String>, width: Length) -> Container<'_, Message, StyleType> {
    let mut col = Column::new().spacing(2);
    for item in items {
        col = col.push(Text::new(item).size(FONT_SIZE_FOOTER));
    }
    Container::new(
        Column::new()
            .spacing(5)
            .push(Text::new(title).class(TextType::Subtitle))
            .push(
                Scrollable::with_direction(col, Direction::Vertical(ScrollbarType::properties()))
                    .height(Length::Fill),
            ),
    )
    .width(width)
    .height(Length::Fill)
}

#[allow(clippy::too_many_lines)]
fn app_details<'a>(
    sniffer: &'a Sniffer,
    stats: &HashMap<&Program, AppStats>,
) -> Container<'a, Message, StyleType> {
    let Some(program) = sniffer.selected_application.as_ref() else {
        return Container::new(
            Text::new("Select an application to drill down into its connections")
                .class(TextType::Dimmed),
        )
        .center_x(Length::Fill)
        .height(Length::FillPortion(1))
        .class(ContainerType::BorderedRound);
    };
    let data_repr = sniffer.conf.data_repr;
    let bytes = DataRepr::bytes(false);
    let data = sniffer
        .program_lookup
        .as_ref()
        .and_then(|pl| pl.programs().get(program).copied())
        .unwrap_or_default();
    let s = stats.get(program);

    let domain = |ip: &IpAddr| {
        sniffer
            .addresses_resolved
            .get(ip)
            .map(|(domain, _)| domain.clone())
            .filter(|d| !d.is_empty() && d != &ip.to_string())
    };

    let mut endpoints: Vec<(&IpAddr, &u128)> =
        s.map_or_else(Vec::new, |s| s.endpoints.iter().collect());
    endpoints.sort_by_key(|(_, b)| std::cmp::Reverse(**b));
    let endpoints = endpoints
        .into_iter()
        .take(MAX_ROWS)
        .map(|(ip, b)| {
            let name = domain(ip).map_or_else(|| ip.to_string(), |d| format!("{d} ({ip})"));
            format!("{}  {}", clip_text(&name, 60), bytes.formatted_string(*b))
        })
        .collect();

    let mut ports: Vec<(&u16, &u128)> =
        s.map_or_else(Vec::new, |s| s.remote_ports.iter().collect());
    ports.sort_by_key(|(_, b)| std::cmp::Reverse(**b));
    let ports = ports
        .into_iter()
        .take(MAX_ROWS)
        .map(|(p, b)| format!("{p}  {}", bytes.formatted_string(*b)))
        .collect();

    let protocols = s.map_or_else(Vec::new, |s| s.protocols.iter().cloned().collect());

    let mut conns: Vec<(&AddressPortPair, &InfoAddressPortPair)> = sniffer
        .info_traffic
        .map
        .iter()
        .filter(|(_, v)| &v.program == program)
        .collect();
    conns.sort_by_key(|(_, v)| std::cmp::Reverse(v.final_instant));
    let mut conn_col = Column::new().padding(Padding::ZERO.right(15));
    for (key, val) in conns.into_iter().take(MAX_ROWS) {
        let (rip, rport) = remote(key, val);
        let arrow = match val.traffic_direction {
            TrafficDirection::Outgoing => "→",
            TrafficDirection::Incoming => "←",
        };
        let fmt_port = |p: Option<u16>| p.map_or_else(String::new, |p| format!(":{p}"));
        let who = format!(
            "{}{}",
            val.attribution.confidence.symbol(),
            val.attribution
                .pid
                .map_or_else(String::new, |p| format!(" {p}"))
        );
        let line = format!(
            "{who:<8} {:<6} {:<7} {arrow} {}{}  {}  {}  {}",
            key.protocol.to_string(),
            fmt_port(local_port(key, val)),
            rip,
            fmt_port(rport),
            domain(&rip).map_or_else(String::new, |d| clip_text(&d, 40)),
            val.service,
            data_repr.formatted_string(val.transmitted_data(data_repr)),
        );
        conn_col = conn_col.push(
            button(
                Text::new(line)
                    .size(FONT_SIZE_FOOTER)
                    .class(match val.traffic_direction {
                        TrafficDirection::Outgoing => TextType::Outgoing,
                        TrafficDirection::Incoming => TextType::Incoming,
                    }),
            )
            .padding(1)
            .width(Length::Fill)
            .on_press(Message::ShowModal(MyModal::ConnectionDetails(*key)))
            .class(ButtonType::Neutral),
        );
    }

    let title = Row::new()
        .spacing(20)
        .align_y(Alignment::Center)
        .push(
            Text::new(program.label())
                .class(TextType::Title)
                .size(FONT_SIZE_TITLE),
        )
        .push(rate_text(&data))
        .push(Text::new(s.map_or_else(String::new, |s| {
            let pids: Vec<String> = s.pids.iter().map(u32::to_string).collect();
            format!("{}  PID {}", s.attribution_summary(), pids.join(", "))
        })))
        .push(Text::new(format!(
            "Total ↓ {}  ↑ {}",
            bytes.formatted_string(data.incoming_data(bytes)),
            bytes.formatted_string(data.outgoing_data(bytes)),
        )))
        .push(Space::new().width(Length::Fill))
        .push(
            button(Text::new("Open in Inspect").size(FONT_SIZE_FOOTER))
                .padding([4, 10])
                .on_press(Message::Search(SearchParameters::new_program_search(
                    program,
                ))),
        );

    let mut col = Column::new().spacing(8).push(title);
    if let Some(path) = Some(program.path()).filter(|p| !p.is_empty()) {
        col = col.push(
            Text::new(path)
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed),
        );
    }
    if program.is_unknown() {
        col = col.push(
            Text::new(
                "Owning process could not be resolved (connection closed before lookup, \
                 port reused, or insufficient privileges). Shown as-is; not guessed.",
            )
            .size(FONT_SIZE_FOOTER)
            .class(TextType::Dimmed),
        );
    }
    col = col.push(
        Row::new()
            .spacing(15)
            .height(Length::Fill)
            .push(list_panel("Endpoints", endpoints, Length::FillPortion(3)))
            .push(list_panel("Remote ports", ports, Length::FillPortion(1)))
            .push(list_panel("Protocols", protocols, Length::FillPortion(1)))
            .push(
                Container::new(
                    Column::new()
                        .spacing(5)
                        .push(Text::new("Connections").class(TextType::Subtitle))
                        .push(
                            Scrollable::with_direction(
                                conn_col,
                                Direction::Vertical(ScrollbarType::properties()),
                            )
                            .height(Length::Fill),
                        ),
                )
                .width(Length::FillPortion(6)),
            ),
    );

    Container::new(col)
        .padding(10)
        .height(Length::FillPortion(1))
        .class(ContainerType::BorderedRound)
}
