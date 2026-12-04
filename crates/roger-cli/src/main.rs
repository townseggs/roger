use std::{process::ExitCode, sync::Arc};

use clap::Parser;
use roger_cli::{Cli, IntegratedRuntimeHooks, run};
use tokio::sync::watch;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if let Err(error) = shutdown_signal().await {
            eprintln!("failed to install signal handler: {error}");
        }
        let _ = shutdown_tx.send(true);
    });

    match run(cli, shutdown_rx, Arc::new(IntegratedRuntimeHooks)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("roger: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = terminate.recv() => {}
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
