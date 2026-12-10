use pretty_env_logger;
use std::env::args_os;
use std::ffi::OsString;
use std::process::exit;
use tracing::info;
use prometheus::{IntCounter, IntCounterVec, register_int_counter, register_int_counter_vec};

fn parse_num_option<N: std::str::FromStr>(opt: Option<OsString>, flag: &'static str) -> N {
    let opt = match opt {
        Some(o) => o,
        None => {
            eprintln!("Missing value for {}", flag);
            exit(2);
        }
    };
    if let Some(opt) = opt.to_str() {
        if let Ok(opt) = opt.parse() {
            return opt;
        }
    }
    eprintln!("Invalid value for {}", flag);
    exit(2);
}

fn parse_string_option(opt: Option<OsString>, flag: &'static str) -> String {
    let opt = match opt {
        Some(o) => o,
        None => {
            eprintln!("Missing value for {}", flag);
            exit(2);
        }
    };
    if let Some(opt) = opt.to_str() {
        return opt.to_owned();
    }
    eprintln!("Invalid value for {}", flag);
    exit(2);
}

fn start_prometheus_server(port: u16) {
    use tokio::runtime::Builder;
    use warp::Filter;
    use warp::http::Response;
    use prometheus::{Encoder, TextEncoder, gather};

    std::thread::spawn(move || {
        info!("Starting Prometheus HTTP server on port {}", port);

        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let addr: std::net::SocketAddr = ([0, 0, 0, 0], port).into();
            let routes = warp::path("metrics").map(move || {
                let mut buffer = vec![];
                let encoder = TextEncoder::new();
                let metric_families = gather();
                encoder.encode(&metric_families, &mut buffer).unwrap();

                Response::builder()
                    .header("Content-type", "text/plain")
                    .body(buffer)
            });
            warp::serve(routes).run(addr).await;
        });
    });
}

fn main() {
    // Initialize logging
    pretty_env_logger::init_timed();

    // Parse command line
    let mut metrics_port = None;
    let mut device_name: Option<String> = None;
    let mut flows: Vec<(String, String)> = Vec::new();

    let mut args = args_os();
    args.next();
    let usage = format!(
        "\
Usage: pcap-exporter [options] FLOW_NAME FLOW_BPF [FLOW_NAME FLOW_BPF ...]
Options:
    --metrics PORT
        Expose the statistics in Prometheus format on HTTP PORT
    --device DEVICE
        Use this network device, otherwise default
Environment variables:
    RUST_LOG
        Controls the logging level, for example \"info\"
        or \"pcap-exporter::copy=debug\"",
    );
    while let Some(arg) = args.next() {
        if &arg == "--help" {
            println!("{}", usage);
            exit(0);
        } else if &arg == "--metrics" {
            metrics_port = Some(parse_num_option(args.next(), "--metrics"));
        } else if &arg == "--device" {
            device_name = Some(parse_string_option(args.next(), "--device"));
        } else {
            let name = parse_string_option(Some(arg), "flow name");
            let source = parse_string_option(args.next(), "flow BPF");
            flows.push((name, source));
        }
    }

    let metrics_port = metrics_port.unwrap_or(8065);

    start_prometheus_server(metrics_port);

    if let Err(err) = capture(device_name, flows) {
        eprintln!("{}", err);
        exit(1);
    }
}

fn capture(device_name: Option<String>, flows: Vec<(String, String)>) -> Result<(), Box<dyn std::error::Error>> {
    use pcap::{Capture, Device};

    // Find device
    let device: Device = if let Some(name) = device_name {
        Device::from(name.as_str())
    } else {
        Device::lookup()?.ok_or("No such device".to_owned())?
    };

    // Start capture
    let mut cap = Capture::from_device(device)?
        .snaplen(9000)
        .timeout(1000) // 1000ms
        .open()?;

    // Compile flow selectors
    let flows = {
        let mut new_flows = Vec::new();
        for (name, source) in flows {
            new_flows.push((name, cap.compile(&source, true)?, source));
        }
        new_flows
    };

    // Set global filter
    if flows.len() > 0 {
        let mut global_filter = "(".to_owned();
        for (_, _, source) in &flows {
            if global_filter.len() > 1 {
                global_filter.push_str(") or (");
            }
            global_filter.push_str(source);
        }
        global_filter.push(')');
        cap.filter(&global_filter, true)?;
    }

    // Initialize counters
    let packets: IntCounterVec = register_int_counter_vec!(
        "pcap_packets_total",
        "Number of packets in this flow.",
        &["flow"],
    ).unwrap();
    let bytes: IntCounterVec = register_int_counter_vec!(
        "pcap_bytes_total",
        "Number of bytes in this flow.",
        &["flow"],
    ).unwrap();
    for (name, _, _) in &flows {
        packets.with_label_values(&[&name]).inc_by(0);
        bytes.with_label_values(&[&name]).inc_by(0);
    }
    let overflows: IntCounter = register_int_counter!(
        "pcap_overflows_total",
        "Number of time the capture overflowed (packets were lost)",
    ).unwrap();

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                for (name, prog, _) in &flows {
                    if prog.filter(&packet) {
                        packets.with_label_values(&[&name]).inc();
                        bytes.with_label_values(&[&name]).inc_by(packet.data.len() as u64);
                    }
                }
            }
            Err(pcap::Error::BufferOverflow) => overflows.inc(),
            Err(e) => return Err(e.into()),
        }
    }
}
