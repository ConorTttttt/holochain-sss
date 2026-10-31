//! Social recovery of a lost vault key, on real conductors.
//!
//! Starts one owner and N guardians, each on its own conductor, then runs the
//! whole lifecycle: encrypt a vault, split its key, lose the key, shut down some
//! guardians, and recover from the rest.
//!
//! ```text
//! scripts/demo.sh --guardians 5 --threshold 3 --offline 2
//! ```
//!
//! Every approval here is automatic because this is a demonstration. In a real
//! application each `accept` and `approve` is a human decision.

use std::process::ExitCode;
use std::time::Duration;

use sss_holochain::sss_native::engine::Event;
use sss_holochain::sss_native::{generate_key, vault};
use sss_integration::{with_conductors, Network};

const WAIT: Duration = Duration::from_secs(60);
const REQUEST_TTL_MS: u64 = 60 * 60 * 1000;
const VAULT_CONTENTS: &[u8] = b"The deeds are in the blue folder.";

struct Options {
    guardians: usize,
    threshold: usize,
    offline: usize,
}

fn parse_options() -> Result<Options, String> {
    let mut options = Options {
        guardians: 5,
        threshold: 3,
        offline: 2,
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(flag) = arguments.next() {
        let value = arguments
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))?
            .parse::<usize>()
            .map_err(|_| format!("{flag} needs a number"))?;
        match flag.as_str() {
            "--guardians" => options.guardians = value,
            "--threshold" => options.threshold = value,
            "--offline" => options.offline = value,
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    if options.threshold < 2 || options.threshold > options.guardians {
        return Err("--threshold must lie between 2 and --guardians".into());
    }
    if options.offline > options.guardians {
        return Err("--offline cannot exceed --guardians".into());
    }
    Ok(options)
}

fn main() -> ExitCode {
    match parse_options() {
        Ok(options) => with_conductors(run(options)),
        Err(message) => {
            eprintln!("{message}");
            eprintln!("usage: social-recovery [--guardians N] [--threshold T] [--offline K]");
            ExitCode::from(2)
        }
    }
}

async fn run(options: Options) -> ExitCode {
    let Options {
        guardians: count,
        threshold,
        offline,
    } = options;

    println!(
        "Starting 1 owner and {count} guardians on {} conductors...",
        count + 1
    );
    let mut net = Network::start(count + 1, "social-recovery").await;
    let guardians = net.ids(1..count + 1);

    let key = generate_key();
    let sealed_vault = vault::encrypt(key.as_slice(), VAULT_CONTENTS).unwrap();
    println!(
        "Owner encrypted a vault of {} bytes with a random 256-bit key.",
        VAULT_CONTENTS.len()
    );

    let plan = net.agents[0]
        .node
        .create_recovery_plan(&guardians, threshold as u16, None, None)
        .await
        .unwrap();
    net.agents[0].node.invite_guardians(plan).await.unwrap();
    println!("Owner invited {count} guardians.");
    for guardian in &mut net.agents[1..] {
        guardian
            .poll_until(WAIT, |report, _| {
                report
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::GuardianInvited { .. }))
            })
            .await
            .unwrap();
        guardian.node.accept_guardian_role(plan).await.unwrap();
    }
    net.agents[0]
        .poll_until(WAIT, |_, node| {
            node.get_recovery_plan_status(plan).unwrap().accepted.len() == count
        })
        .await
        .unwrap();
    println!("All guardians accepted. Sealing one share to each...");

    net.agents[0]
        .node
        .distribute_shares(plan, key.as_slice())
        .await
        .unwrap();
    for guardian in &mut net.agents[1..] {
        guardian
            .poll_until(WAIT, |report, _| {
                report
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::ShareStored { .. }))
            })
            .await
            .unwrap();
    }
    net.agents[0]
        .poll_until(WAIT, |_, node| {
            node.get_recovery_plan_status(plan)
                .unwrap()
                .acknowledged
                .len()
                == count
        })
        .await
        .unwrap();
    println!("All guardians stored their shares in encrypted local stores.");
    net.settle().await;

    println!("The owner loses the vault key.");
    let original = key.to_vec();
    drop(key);

    for index in (count + 1 - offline)..(count + 1) {
        net.take_offline(index).await;
    }
    println!("{offline} guardian conductors are shut down.");

    println!("Owner requests recovery with a fresh channel key...");
    let request_id = net.agents[0]
        .node
        .request_recovery(plan.plan_id, REQUEST_TTL_MS)
        .await
        .unwrap();

    let online = count - offline;
    let mut approvals = 0;
    for guardian in net.agents[1..=online].iter_mut().take(threshold) {
        guardian
            .poll_until(WAIT, |report, _| {
                report
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::RecoveryRequested(_)))
            })
            .await
            .unwrap();
        guardian
            .node
            .approve_recovery_request(request_id)
            .await
            .unwrap();
        approvals += 1;
        println!("Guardian {approvals} approved and released its share.");
    }
    if approvals < threshold {
        println!("Only {approvals} of the {threshold} guardians needed are available.");
        // Attempt it anyway: the refusal must come from the engine, not this count.
        net.agents[0]
            .poll_until(WAIT, |_, node| {
                usize::from(node.get_recovery_status(&request_id).unwrap().collected) == approvals
            })
            .await
            .unwrap();
        let refusal = match net.agents[0].node.complete_recovery(&request_id) {
            Err(error) => error,
            Ok(_) => panic!("recovery completed below the threshold"),
        };
        println!("Recovery refused: {refusal}");
        println!("This is the scheme working as designed.");
        net.shutdown().await;
        return ExitCode::FAILURE;
    }

    net.agents[0]
        .poll_until(WAIT, |_, node| {
            node.get_recovery_status(&request_id).unwrap().ready()
        })
        .await
        .unwrap();
    let recovered = net.agents[0].node.complete_recovery(&request_id).unwrap();
    assert_eq!(recovered.as_slice(), original.as_slice());
    println!("Owner reconstructed the key and it passed authentication.");

    let opened = vault::decrypt(&recovered, &sealed_vault).unwrap();
    println!("Vault decrypted: {:?}", String::from_utf8_lossy(&opened));
    net.shutdown().await;
    ExitCode::SUCCESS
}
