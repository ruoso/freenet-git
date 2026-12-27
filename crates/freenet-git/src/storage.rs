//! Storage providers: parties that keep a repo's packs outside the network and
//! put them back on request (freenet-core#6957).
//!
//! The owner names a repo's providers in a signed `storage-policy` extension of
//! the repo state, which the repo contract carries without interpreting. A push
//! then pins each new bundle with every provider, and a reader that finds a
//! bundle missing asks them to restore it.
//!
//! The repo's own key is the account at the provider. It needs no extra secret,
//! readers can tell from the repo state whose receipts to look for, and nothing
//! links the repos of one user.

use std::collections::VecDeque;
use std::time::Duration;

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use freenet_cas_client::{describe, unix_now, Address, Node, Provider, Restore, BLOB_BLAKE3_CODE};
use freenet_cas_types::{
    account_id, from_canonical, to_canonical, Bytes32, ContentId, ProviderRef, Root, Shape,
};
use freenet_git_types::signing::sign_extension;
use freenet_git_types::{ExtensionEntry, ObjectBundle, PublicKey, RepoParams, RepoState};
use freenet_stdlib::client_api::WebApi;
use freenet_stdlib::prelude::{CodeHash, ContractInstanceId, ContractKey};
use serde::{Deserialize, Serialize};

use crate::wsclient;

/// Extension key of the storage policy.
pub const STORAGE_POLICY_EXTENSION_KEY: &str = "storage-policy";

/// Env var: seconds to wait for a provider to confirm a pin or restore a
/// bundle.
pub const STORAGE_WAIT_ENV: &str = "FREENET_GIT_STORAGE_WAIT_SECS";
const DEFAULT_WAIT: Duration = Duration::from_secs(300);
/// Added per chunk, since a provider restores or stores them one by one.
const WAIT_PER_CHUNK: Duration = Duration::from_secs(10);

const POLICY_VERSION: u8 = 1;

/// The extension value, in canonical CBOR.
#[derive(Serialize, Deserialize)]
struct PolicyV1 {
    version: u8,
    /// `freenet-cas:` references, most preferred first.
    providers: Vec<String>,
}

/// The providers a repo's owner has named, most preferred first.
pub fn read_policy(state: &RepoState) -> Result<Vec<ProviderRef>> {
    let Some(entry) = state.extensions.get(STORAGE_POLICY_EXTENSION_KEY) else {
        return Ok(Vec::new());
    };
    let policy: PolicyV1 = from_canonical(&entry.value).context("decode storage policy")?;
    anyhow::ensure!(
        policy.version == POLICY_VERSION,
        "storage policy has version {}, this freenet-git knows version {POLICY_VERSION}",
        policy.version
    );
    let parse = |p: &String| p.parse().with_context(|| format!("storage policy: {p}"));
    policy.providers.iter().map(parse).collect()
}

/// Sign a policy that replaces the one in `state`.
pub fn sign_policy(
    params: &RepoParams,
    key: &SigningKey,
    state: &RepoState,
    providers: &[ProviderRef],
) -> ExtensionEntry {
    let previous = state.extensions.get(STORAGE_POLICY_EXTENSION_KEY);
    let value = to_canonical(&PolicyV1 {
        version: POLICY_VERSION,
        providers: providers.iter().map(ToString::to_string).collect(),
    });
    let seq = previous.map_or(0, |e| e.update_seq) + 1;
    sign_extension(params, key, STORAGE_POLICY_EXTENSION_KEY, value, seq)
}

/// The account a repo has with every provider: its owner key, as the text to
/// give to the provider.
pub fn account(owner: &PublicKey) -> String {
    bs58::encode(owner).into_string()
}

/// What a provider holds for a bundle: the pack, or the manifest and chunks.
fn root(bundle: &ObjectBundle) -> Root {
    let (hash, shape) = match bundle {
        ObjectBundle::SinglePack { pack_hash, .. } => (pack_hash, Shape::Blob),
        ObjectBundle::ChunkedPack { manifest_hash, .. } => (manifest_hash, Shape::Manifest),
    };
    Root {
        id: ContentId::blake3(*hash),
        shape,
    }
}

fn wait_for(bundle: &ObjectBundle) -> Duration {
    let base = match std::env::var(STORAGE_WAIT_ENV) {
        Ok(s) => s
            .trim()
            .parse()
            .map(Duration::from_secs)
            .unwrap_or_else(|_| {
                eprintln!(
                    "warning: {STORAGE_WAIT_ENV}={s:?} is not a number of seconds; ignoring it"
                );
                DEFAULT_WAIT
            }),
        Err(_) => DEFAULT_WAIT,
    };
    match bundle {
        ObjectBundle::SinglePack { .. } => base,
        ObjectBundle::ChunkedPack { chunk_count, .. } => base + WAIT_PER_CHUNK * *chunk_count,
    }
}

/// A node connection for the provider protocol.
struct CasNode {
    api: WebApi,
    timeout: Duration,
}

impl CasNode {
    async fn connect(ws_url: &str, timeout: Duration) -> Result<Self> {
        let api = wsclient::connect(ws_url).await?;
        Ok(Self { api, timeout })
    }
}

impl Node for CasNode {
    async fn get(&mut self, contract: &Address) -> Result<Option<Vec<u8>>> {
        let id = ContractInstanceId::new(contract.id);
        match wsclient::get_state_and_code(&mut self.api, id, true, true, self.timeout).await {
            Ok(state) => Ok(Some(state)),
            Err(e) if wsclient::is_unavailable(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn update(&mut self, contract: &Address, delta: Vec<u8>) -> Result<()> {
        let id = ContractInstanceId::new(contract.id);
        let key = ContractKey::from_id_and_code(id, CodeHash::new(*contract.code_hash));
        wsclient::update_contract(&mut self.api, key, delta, self.timeout).await
    }
}

/// A repo's storage providers.
pub struct Storage {
    providers: Vec<ProviderRef>,
    account_id: Bytes32,
    ws_url: String,
    timeout: Duration,
}

impl Storage {
    /// The providers named by the repo's policy, or `None` if it names none.
    ///
    /// A policy this version cannot read is reported and otherwise ignored: it
    /// must not stop a fetch that may not need it.
    pub fn of_repo(
        state: &RepoState,
        pack_wasm: &[u8],
        ws_url: &str,
        timeout: Duration,
    ) -> Option<Self> {
        let providers = read_policy(state).unwrap_or_else(|e| {
            eprintln!("warning: ignoring the repo's storage providers: {e:#}");
            Vec::new()
        });
        if providers.is_empty() {
            return None;
        }
        if *blake3::hash(pack_wasm).as_bytes() != BLOB_BLAKE3_CODE {
            eprintln!(
                "warning: ignoring the repo's storage providers: they work only with the \
                 bundled pack contract, and another one is in use"
            );
            return None;
        }
        Some(Self {
            providers,
            account_id: account_id(&Bytes32::new(state.owner)),
            ws_url: ws_url.to_owned(),
            timeout,
        })
    }

    /// Pin bundles with every provider, or renew them, reporting progress on
    /// stderr. Returns whether every provider now holds every bundle.
    pub async fn pin(&self, repo_key: &SigningKey, bundles: &[ObjectBundle]) -> bool {
        let mut all_held = true;
        for provider in &self.providers {
            eprintln!("==> asking {provider} to keep {} bundle(s)", bundles.len());
            if let Err(e) = self.pin_with(provider, repo_key, bundles).await {
                eprintln!("    {e:#}");
                all_held = false;
            }
        }
        all_held
    }

    async fn pin_with(
        &self,
        provider: &ProviderRef,
        repo_key: &SigningKey,
        bundles: &[ObjectBundle],
    ) -> Result<()> {
        let mut node = CasNode::connect(&self.ws_url, self.timeout).await?;
        let provider = Provider::resolve(&mut node, provider).await?;
        let mut refused = 0;
        for (i, bundle) in bundles.iter().enumerate() {
            // An error here is a provider that does not answer. It would not
            // answer for the remaining bundles either, so give up on it.
            let receipt = provider
                .pin(&mut node, repo_key, &root(bundle), wait_for(bundle))
                .await?;
            eprintln!(
                "    bundle {}/{}: {}",
                i + 1,
                bundles.len(),
                describe(&receipt)
            );
            if !receipt.is_live(unix_now()) {
                refused += 1;
            }
        }
        anyhow::ensure!(refused == 0, "{refused} bundle(s) not held");
        Ok(())
    }

    /// Start restoring a bundle that is missing from the network. `None` if no
    /// provider can help; the reasons are reported on stderr.
    pub async fn restore(&self, bundle: &ObjectBundle) -> Option<BundleRestore> {
        eprintln!("==> bundle is missing from the network; looking for a storage provider");
        let mut node = match CasNode::connect(&self.ws_url, self.timeout).await {
            Ok(node) => node,
            Err(e) => {
                eprintln!("    {e:#}");
                return None;
            }
        };
        let mut holders = VecDeque::new();
        for provider in &self.providers {
            match self.holder(&mut node, provider, bundle).await {
                Ok(restore) => holders.push_back((*provider, restore)),
                Err(e) => eprintln!("    {provider}: {e:#}"),
            }
        }
        let (first, _) = holders.front()?;
        eprintln!("    asking {first} to restore it");
        Some(BundleRestore { node, holders })
    }

    async fn holder(
        &self,
        node: &mut CasNode,
        provider: &ProviderRef,
        bundle: &ObjectBundle,
    ) -> Result<Restore> {
        let provider = Provider::resolve(node, provider).await?;
        let root = root(bundle).id;
        let receipt = provider
            .receipt(node, &self.account_id, &root)
            .await?
            .context("has no receipt for this bundle")?;
        anyhow::ensure!(receipt.is_live(unix_now()), "{}", describe(&receipt));
        Ok(provider.restore(root, wait_for(bundle)))
    }

    /// Report what every provider says about each bundle on stdout. Returns
    /// whether all are held everywhere.
    pub async fn status(&self, bundles: &[ObjectBundle]) -> Result<bool> {
        let mut node = CasNode::connect(&self.ws_url, self.timeout).await?;
        let mut all_held = true;
        for reference in &self.providers {
            println!("{reference}");
            let receipts = async {
                let provider = Provider::resolve(&mut node, reference).await?;
                provider.receipts(&mut node, &self.account_id).await
            };
            let receipts = match receipts.await {
                Ok(receipts) => receipts,
                Err(e) => {
                    println!("  {e:#}");
                    all_held = false;
                    continue;
                }
            };
            for bundle in bundles {
                let root = root(bundle);
                let receipt = receipts.iter().find(|r| r.root == root.id);
                all_held &= receipt.is_some_and(|r| r.is_live(unix_now()));
                let status = receipt.map_or_else(|| "not pinned".to_owned(), describe);
                println!("  {root}: {status}");
            }
        }
        Ok(all_held)
    }
}

/// A bundle being restored by the providers that hold it, one after another.
pub struct BundleRestore {
    node: CasNode,
    holders: VecDeque<(ProviderRef, Restore)>,
}

impl BundleRestore {
    /// Give the provider a moment before the next attempt to read the bundle.
    /// Returns false once every provider has had its time.
    pub async fn wait(&mut self) -> bool {
        while let Some((provider, restore)) = self.holders.front_mut() {
            match restore.wait(&mut self.node).await {
                Ok(()) => return true,
                Err(e) => eprintln!("    {provider}: {e:#}"),
            }
            self.holders.pop_front();
            if let Some((next, _)) = self.holders.front() {
                eprintln!("    asking {next} to restore it");
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_git_types::{pubkey_prefix, validate_state};

    fn provider(n: u8) -> ProviderRef {
        ProviderRef {
            provider_pk: Bytes32::new([n; 32]),
            descriptor_code: Bytes32::new([n + 100; 32]),
        }
    }

    fn repo() -> (RepoParams, SigningKey, RepoState) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let owner = key.verifying_key().to_bytes();
        let params = RepoParams {
            prefix: pubkey_prefix(&owner, 12),
        };
        let state =
            crate::state_init::initial_repo_state(&params, &key, "r", "", "refs/heads/main");
        (params, key, state)
    }

    fn set_policy(state: &mut RepoState, entry: ExtensionEntry) {
        let key = STORAGE_POLICY_EXTENSION_KEY.to_owned();
        state.extensions.insert(key, entry);
    }

    #[test]
    fn policy_round_trips_and_the_repo_contract_accepts_it() {
        let (params, key, mut state) = repo();
        assert!(read_policy(&state).unwrap().is_empty());

        for (seq, providers) in [(1, vec![provider(1), provider(2)]), (2, vec![])] {
            let entry = sign_policy(&params, &key, &state, &providers);
            assert_eq!(entry.update_seq, seq);
            set_policy(&mut state, entry);
            validate_state(&params, &state).unwrap();
            assert_eq!(read_policy(&state).unwrap(), providers);
        }
    }

    #[test]
    fn unreadable_policy_is_an_error_but_does_not_block_readers() {
        let (params, key, mut state) = repo();
        let entry = sign_extension(&params, &key, STORAGE_POLICY_EXTENSION_KEY, vec![0xff], 1);
        set_policy(&mut state, entry);
        assert!(read_policy(&state).is_err());
        let wasm = crate::PACK_CONTRACT_WASM;
        assert!(Storage::of_repo(&state, wasm, "", DEFAULT_WAIT).is_none());
    }

    #[test]
    fn providers_need_the_bundled_pack_contract() {
        let (params, key, mut state) = repo();
        let entry = sign_policy(&params, &key, &state, &[provider(1)]);
        set_policy(&mut state, entry);
        let wasm = crate::PACK_CONTRACT_WASM;
        assert!(Storage::of_repo(&state, wasm, "", DEFAULT_WAIT).is_some());
        assert!(Storage::of_repo(&state, b"other", "", DEFAULT_WAIT).is_none());
    }

    /// A provider must be able to read the manifests freenet-git writes.
    #[test]
    fn chunked_pack_manifest_is_a_cas_manifest() {
        let chunks = [vec![1; 4], vec![2; 4], vec![3; 1]];
        let ours = freenet_git_types::chunked::ChunkedPackManifestV1::from_chunks(4, &chunks);
        let theirs = freenet_cas_types::ManifestV1::decode(&ours.to_bytes()).unwrap();
        assert_eq!(theirs.total_size, 9);
        assert_eq!(theirs.encode(), ours.to_bytes());
    }

    #[test]
    fn only_missing_content_counts_as_unavailable() {
        let unavailable = |msg: &str| {
            wsclient::is_unavailable(&anyhow::anyhow!(msg.to_owned()).context("GET chunk 3"))
        };
        assert!(unavailable(
            "recv: get exhausted all peers after 4 attempts"
        ));
        assert!(unavailable("contract abc not found on the network"));
        assert!(unavailable("timed out waiting for GET response after 180s"));
        assert!(!unavailable("pack content hash mismatch: got a expected b"));
        assert!(!unavailable("send GET: channel closed"));
    }
}
