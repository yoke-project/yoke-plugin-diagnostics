//! diagnostics-ui: a panel for the diagnostics Plugin, attached to a channel of the application.
//!
//!   diagnostics-ui --instance I --channel C [--unit U] [--save-to DIR]   attached to a channel of a running instance
//!   diagnostics-ui [--unit U] [--save-to DIR]                            as a managed interface (YOKE_SOCKET)
//!
//! What it saves, a report or a core, goes to --save-to, the working directory unless said.

mod controller;

slint::include_modules!();

struct Args {
    address: String,
    unit: String,
    save_to: std::path::PathBuf,
}

fn args() -> Result<Args, String> {
    let (mut instance, mut channel, mut unit, mut save_to) = (None, None, "diagnostics".to_string(), std::path::PathBuf::from("."));
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} takes a value"));
        match flag.as_str() {
            "--instance" => instance = Some(value()?),
            "--channel" => channel = Some(value()?),
            "--unit" => unit = value()?,
            "--save-to" => save_to = value()?.into(),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let getenv = |k: &str| std::env::var(k).ok();
    let path = match (instance, channel) {
        (Some(i), Some(c)) => yoke_sdk::interface::application(&i, &c, getenv).map_err(|e| e.to_string())?,
        (None, None) => yoke_sdk::interface::managed(getenv).map_err(|e| e.to_string())?,
        _ => return Err("--instance and --channel go together".into()),
    };
    Ok(Args { address: path.to_string_lossy().into_owned(), unit, save_to })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = match args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("diagnostics-ui: {err}");
            std::process::exit(2);
        }
    };
    // The runtime outlives the event loop: the attachment's work runs on its workers.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let ui = MainWindow::new()?;
    ui.set_attached_to(format!("{} on {}; saving to {}", a.unit, a.address, a.save_to.display()).into());
    let shared = controller::start(rt.handle().clone(), a.address, a.unit, a.save_to, &ui);
    ui.run()?;
    // The window closed: what this panel started is stopped, so that nothing flows for nobody.
    rt.block_on(controller::finish(shared));
    Ok(())
}
