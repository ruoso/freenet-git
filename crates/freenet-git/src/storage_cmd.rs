//! `freenet-git storage`: choose a repo's storage providers and check on them.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use ed25519_dalek::SigningKey;
use freenet_cas_types::ProviderRef;
use freenet_git_cli::storage::{self, Storage, MAX_PROVIDERS, STORAGE_POLICY_EXTENSION_KEY};
use freenet_git_cli::wsclient::{self, DEFAULT_WS_URL};
use freenet_git_cli::{ids, legacy, url, PACK_CONTRACT_WASM, REPO_CONTRACT_WASM};
use freenet_git_types::{update_state, ObjectBundle, RepoParams, RepoState};
use freenet_stdlib::client_api::WebApi;

use crate::{
    detect_mirror_mode, open_bundle_with_prompt, partition_bundles_for_rescue, DetectedMirrorMode,
};

#[derive(Debug, clap::Args)]
pub struct RepoArgs {
    /// Repo URL, e.g. `freenet:RtTzy58hMxAB/my-project`.
    url: String,
    /// WebSocket URL of a local Freenet node.
    #[arg(long, env = "FREENET_GIT_WS_URL", default_value = DEFAULT_WS_URL)]
    ws_url: String,
    /// Per-operation timeout.
    #[arg(long, default_value = "180")]
    timeout_secs: u64,
}

#[derive(Debug, Subcommand)]
pub enum StorageCmd {
    /// Add a provider to the repo, after the ones it already has. Prints the
    /// account key the provider must register.
    Add {
        #[command(flatten)]
        repo: RepoArgs,
        /// Reference from the provider: `freenet-cas:<...>`.
        provider: ProviderRef,
    },
    /// Stop using a provider. It keeps what it holds until its receipts expire.
    Remove {
        #[command(flatten)]
        repo: RepoArgs,
        /// The reference it was added with.
        provider: ProviderRef,
    },
    /// Ask every provider to keep all the repo's bundles. Pushes do this for
    /// new bundles; use it after adding a provider, and to renew receipts
    /// before they expire.
    Pin {
        #[command(flatten)]
        repo: RepoArgs,
    },
    /// Show which bundles each provider holds. Fails unless all are held.
    Status {
        #[command(flatten)]
        repo: RepoArgs,
    },
}

pub fn run(cmd: StorageCmd, identity: &Path) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    runtime.block_on(async {
        match cmd {
            StorageCmd::Add { repo, provider } => {
                let mut repo = Repo::open(repo).await?;
                let key = repo.signing_key(identity)?;
                let mut providers = storage::read_policy(&repo.state)?;
                if providers.contains(&provider) {
                    println!("{provider} is already a storage provider of this repo.");
                } else {
                    if providers.len() >= MAX_PROVIDERS {
                        bail!("a repo can have at most {MAX_PROVIDERS} storage providers");
                    }
                    providers.push(provider);
                    repo.set_providers(&key, &providers).await?;
                    println!("Added {provider}.");
                }
                println!();
                println!("The provider must register this repo's account before it accepts data:");
                println!("  {}", storage::account(&repo.state.owner));
                println!();
                println!("Once it has, store what is already published:");
                println!(
                    "  freenet-git storage pin {}",
                    url::format(&repo.params.prefix)
                );
                Ok(())
            }
            StorageCmd::Remove { repo, provider } => {
                let mut repo = Repo::open(repo).await?;
                let mut providers = storage::read_policy(&repo.state)?;
                let before = providers.len();
                providers.retain(|p| *p != provider);
                if providers.len() == before {
                    bail!("{provider} is not a storage provider of this repo");
                }
                let key = repo.signing_key(identity)?;
                repo.set_providers(&key, &providers).await?;
                println!("Removed {provider}.");
                Ok(())
            }
            StorageCmd::Pin { repo } => {
                let repo = Repo::open(repo).await?;
                let storage = repo.storage()?;
                let key = repo.signing_key(identity)?;
                if !storage.pin(&key, &repo.live_bundles()).await {
                    bail!("not every provider holds every bundle");
                }
                Ok(())
            }
            StorageCmd::Status { repo } => {
                let repo = Repo::open(repo).await?;
                if !repo.storage()?.status(&repo.live_bundles()).await? {
                    bail!("not every provider holds every bundle");
                }
                Ok(())
            }
        }
    })
}

/// A repo and its current state.
struct Repo {
    args: RepoArgs,
    params: RepoParams,
    api: WebApi,
    state: RepoState,
}

impl Repo {
    async fn open(args: RepoArgs) -> Result<Self> {
        let prefix = url::parse(&args.url)
            .with_context(|| format!("parse {}", args.url))?
            .prefix;
        let params = RepoParams { prefix };
        let mut api = wsclient::connect(&args.ws_url).await?;
        let result = wsclient::get_state_with_legacy_fallback(
            &mut api,
            ids::repo_contract_id_from_prefix(REPO_CONTRACT_WASM, &params.prefix),
            &params.to_bytes(),
            legacy::CONTRACT_LINEAGE,
            Duration::from_secs(args.timeout_secs),
        )
        .await?;
        let state = RepoState::from_bytes(&result.state)?;
        Ok(Self {
            args,
            params,
            api,
            state,
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.args.timeout_secs)
    }

    fn signing_key(&self, identity: &Path) -> Result<SigningKey> {
        let prefix = &self.params.prefix;
        let bundle = open_bundle_with_prompt(identity)?;
        let entry = bundle
            .repos
            .iter()
            .find(|r| r.prefix == *prefix)
            .ok_or_else(|| {
                anyhow!(
                    "only the repo's owner can do this, and the identity at {} does not own {prefix}",
                    identity.display()
                )
            })?;
        let secret: [u8; 32] = entry
            .repo_secret
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("the identity's key for {prefix} has the wrong length"))?;
        Ok(SigningKey::from_bytes(&secret))
    }

    fn storage(&self) -> Result<Storage> {
        Storage::of_repo(
            &self.state,
            PACK_CONTRACT_WASM,
            &self.args.ws_url,
            self.timeout(),
        )
        .context("this repo has no storage providers; see `freenet-git storage add`")
    }

    /// The bundles worth keeping, by the same rule as `rescue`.
    fn live_bundles(&self) -> Vec<ObjectBundle> {
        let snapshot = matches!(
            detect_mirror_mode(&self.state),
            Some(DetectedMirrorMode::Snapshot)
        );
        let (bundles, _) = partition_bundles_for_rescue(&self.state, snapshot);
        bundles.into_iter().map(|(_, r)| r.bundle.clone()).collect()
    }

    async fn set_providers(&mut self, key: &SigningKey, providers: &[ProviderRef]) -> Result<()> {
        let entry = storage::sign_policy(&self.params, key, &self.state, providers);
        let mut delta = RepoState::default();
        delta
            .extensions
            .insert(STORAGE_POLICY_EXTENSION_KEY.to_owned(), entry);
        self.state = update_state(&self.params, &self.state, &delta)
            .map_err(|e| anyhow!("the new policy is not valid: {e}"))?;
        let timeout = self.timeout();
        wsclient::update_state(
            &mut self.api,
            ids::repo_contract_id_from_prefix(REPO_CONTRACT_WASM, &self.params.prefix),
            REPO_CONTRACT_WASM,
            bincode::serialize(&delta)?,
            timeout,
        )
        .await
    }
}
