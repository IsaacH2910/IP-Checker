use is_terminal::IsTerminal;
use once_cell::sync::Lazy;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

static USE_COLOR: AtomicBool = AtomicBool::new(true);

static COLOR_INIT: Lazy<()> = Lazy::new(|| {
    let on = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    USE_COLOR.store(on, Ordering::Relaxed);
});

pub fn init_color() {
    Lazy::force(&COLOR_INIT);
}

pub fn set_use_color(on: bool) {
    init_color();
    USE_COLOR.store(on, Ordering::Relaxed);
}

fn use_color() -> bool {
    init_color();
    USE_COLOR.load(Ordering::Relaxed)
}

fn paint(text: &str, code: &str) -> String {
    if use_color() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn good(t: &str) -> String {
    paint(t, "32")
}
pub fn bad(t: &str) -> String {
    paint(t, "31")
}
pub fn warn(t: &str) -> String {
    paint(t, "33")
}
pub fn dim(t: &str) -> String {
    paint(t, "2")
}
pub fn bold(t: &str) -> String {
    paint(t, "1")
}

pub fn say(text: impl AsRef<str>) {
    let mut out = io::stdout();
    let _ = writeln!(out, "{}", text.as_ref());
    let _ = out.flush();
}

pub fn section(title: &str) {
    say(format!("\n{}", bold(&format!("[{title}]"))));
}

pub fn row(key: &str, value: impl AsRef<str>) {
    say(format!("  {key:<14}: {}", value.as_ref()));
}

pub fn row_colored(key: &str, value: impl AsRef<str>, color: fn(&str) -> String) {
    say(format!("  {key:<14}: {}", color(value.as_ref())));
}

pub fn yes_no(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}
