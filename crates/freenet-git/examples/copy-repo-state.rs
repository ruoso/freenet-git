//! Copy a repo's state, but none of its packs, from one node to another.
//!
//! `scripts/e2e-storage.sh` uses this to set up a node that knows a repo whose
//! packs the network has lost: `copy-repo-state <repo-url> <from-ws> <to-ws>`.

use std::time::Duration;

use anyhow::{bail, Result};
use freenet_git_cli::{ids, url, wsclient, REPO_CONTRACT_WASM};
use freenet_git_types::RepoParams;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [repo, from, to] = &args[..] else {
        bail!("usage: copy-repo-state <repo-url> <from-ws> <to-ws>");
    };
    let timeout = Duration::from_secs(30);
    let params = RepoParams {
        prefix: url::parse(repo)?.prefix,
    };
    let id = ids::repo_contract_id_from_prefix(REPO_CONTRACT_WASM, &params.prefix);
    let mut from = wsclient::connect(from).await?;
    let state = wsclient::get_state(&mut from, id, false, timeout).await?;
    let mut to = wsclient::connect(to).await?;
    wsclient::put_contract(
        &mut to,
        REPO_CONTRACT_WASM,
        params.to_bytes(),
        state,
        timeout,
    )
    .await?;
    Ok(())
}
