use clap::Parser;
use ipcheck::lookup_async_with_socks;
use ipcheck::output::{self, bold, dim, say};
use ipcheck::cmd_history;
use std::io::{self, BufRead, Write};

#[derive(Parser, Debug)]
#[command(
    name = "ipchecker-rs",
    about = "Enter an IP or website — runs every available lookup"
)]
struct Args {
    /// IP, domain, URL, .onion, or "history"
    target: Option<String>,

    /// Disable colored output
    #[arg(long)]
    no_color: bool,

    /// Tor SOCKS5 for .onion (default 127.0.0.1:9050; also IPCHECK_SOCKS / TOR_SOCKS)
    #[arg(long, value_name = "HOST:PORT")]
    socks: Option<String>,

    /// When target is history: show last N entries
    #[arg(short = 'n', default_value_t = 20)]
    n: usize,

    /// When target is history: clear saved lookups
    #[arg(long)]
    clear: bool,
}

fn ask(prompt: &str) -> io::Result<String> {
    let mut out = io::stdout();
    out.write_all(prompt.as_bytes())?;
    out.flush()?;
    let mut line = String::new();
    let n = io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
    }
    Ok(line.trim().to_string())
}

async fn interactive(socks: Option<String>) {
    say(format!(
        "{} — enter an IP or website (blank = your IP)",
        bold("ipchecker")
    ));
    let target = match ask("\nIP or website: ") {
        Ok(t) => t,
        Err(_) => {
            println!();
            return;
        }
    };
    let lower = target.to_lowercase();
    if lower == "q" || lower == "quit" || lower == "exit" {
        return;
    }
    if lower == "history" {
        cmd_history(20, false);
        return;
    }
    match tokio::spawn(async move {
        lookup_async_with_socks(&target, socks.as_deref()).await;
    })
    .await
    {
        Ok(_) => say(dim("\nDone.")),
        Err(_) => println!("\n(cancelled)"),
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    output::init_color();
    if args.no_color {
        output::set_use_color(false);
    }

    if let Some(target) = args.target {
        if target.eq_ignore_ascii_case("history") {
            cmd_history(args.n, args.clear);
        } else {
            lookup_async_with_socks(&target, args.socks.as_deref()).await;
        }
    } else {
        interactive(args.socks).await;
    }
}
