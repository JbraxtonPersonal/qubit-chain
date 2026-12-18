//! Validator key loading and `key` subcommands.

use std::env;
use std::path::PathBuf;

use qubit_core::{ValidatorKeyMaterial, ValidatorSetKeys};

/// How this node obtains its validator keys.
#[derive(Clone, Debug)]
pub enum KeyMode {
    /// Deterministic dev/test keys (`--dev-keys`). CI and local harnesses only.
    /// `validators` is the size of the dev set (`--dev-validators`, default 4).
    Dev { validators: usize },
    /// Production: load/generate private key file + validator-set registry.
    File {
        key_file: PathBuf,
        validator_set: PathBuf,
        /// The launch file of a real network. When given, it is the source of
        /// the validators and of everything the chain starts with.
        genesis: Option<PathBuf>,
    },
}

#[cfg(test)]
impl KeyMode {
    /// The default four-validator dev network.
    pub fn dev() -> Self {
        KeyMode::Dev {
            validators: qubit_core::VALIDATOR_COUNT,
        }
    }
}

/// Resolve this node's own private key material (identity to sign/handshake).
///
/// In [`KeyMode::File`] the key file is created (mode 0600) on first startup if
/// absent; thereafter it is loaded. Cross-checking the resulting public key
/// against the authoritative validator set is deferred to bootstrap, which knows
/// whether the authoritative set is the durably-embedded one or a local file.
pub fn resolve_material(mode: &KeyMode, validator_id: u8) -> Result<ValidatorKeyMaterial, String> {
    match mode {
        KeyMode::Dev { .. } => Ok(ValidatorKeyMaterial::dev_derived(validator_id)),
        KeyMode::File { key_file, .. } => ValidatorKeyMaterial::load_or_generate(key_file)
            .map_err(|e| format!("key file {}: {e:?}", key_file.display())),
    }
}

/// Load the validator-set registry from the external source, if available.
///
/// Returns `None` in [`KeyMode::File`] when the file is absent so a node with
/// durably-embedded genesis can still start from persisted state (bootstrap
/// reconciles the two sources). Dev mode always yields the deterministic set.
pub fn load_external_set(mode: &KeyMode) -> Result<Option<ValidatorSetKeys>, String> {
    match mode {
        KeyMode::Dev { validators } => Ok(Some(ValidatorSetKeys::dev_derived_n(*validators))),
        KeyMode::File {
            genesis: Some(path),
            ..
        } => Ok(Some(load_genesis(path)?.validators)),
        KeyMode::File { validator_set, .. } => {
            if validator_set.exists() {
                ValidatorSetKeys::load(validator_set)
                    .map(Some)
                    .map_err(|e| format!("validator-set {}: {e:?}", validator_set.display()))
            } else {
                Ok(None)
            }
        }
    }
}

/// Read and check a launch file.
pub fn load_genesis(path: &std::path::Path) -> Result<qubit_core::GenesisSpec, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("genesis file {}: {e}", path.display()))?;
    qubit_core::GenesisSpec::parse(&text)
        .map_err(|e| format!("genesis file {}: {e}", path.display()))
}

/// `genesis check <file>`: build the chain a launch file describes and print
/// what operators compare to be sure they hold the same one.
pub fn run_genesis_subcommand() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 || args[2] != "check" {
        return Err("usage: qubit-node genesis check <genesis-file>".into());
    }
    let summary = load_genesis(std::path::Path::new(&args[3]))?.summary()?;
    let hex = |b: &[u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    println!("chain id      {}", hex(&summary.chain_id));
    println!("genesis block {}", hex(&summary.block_hash));
    println!("state root    {}", hex(&summary.state_root));
    println!("validators    {}", summary.validators);
    println!("supply        {}", summary.supply);
    // Each operator finds their own line here and compares it with the
    // fingerprint printed when they exported their key.
    for (id, fingerprint) in summary.fingerprints.iter().enumerate() {
        println!("validator {id:<3} {fingerprint}");
    }
    Ok(())
}

pub fn run_key_subcommand() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        return Err(
            "usage: qubit-node key <export-pubkey|generate> --key-file <path> [--id <N>]".into(),
        );
    }

    match args[2].as_str() {
        "export-pubkey" => key_export_pubkey(&args[3..]),
        "generate" => key_generate(&args[3..]),
        other => Err(format!("unknown key subcommand: {other}")),
    }
}

fn key_export_pubkey(args: &[String]) -> Result<(), String> {
    let mut key_file: Option<PathBuf> = None;
    let mut validator_id = 0u8;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing --key-file value")?,
                ));
            }
            "--id" => {
                i += 1;
                validator_id = args
                    .get(i)
                    .ok_or("missing --id value")?
                    .parse()
                    .map_err(|_| "invalid --id")?;
            }
            "--help" | "-h" => {
                print_key_help();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let path = key_file.ok_or("missing --key-file")?;
    let material =
        ValidatorKeyMaterial::load(&path).map_err(|e| format!("load {}: {e:?}", path.display()))?;
    println!("{}", material.export_pubkey_line(validator_id));
    // On stderr so the line on stdout can be saved to a file as it is.
    eprintln!(
        "fingerprint {} (read this to the coordinator to confirm the line was not changed)",
        qubit_core::key_fingerprint(&material.dsa.public.0)
    );
    Ok(())
}

fn key_generate(args: &[String]) -> Result<(), String> {
    let mut key_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing --key-file value")?,
                ));
            }
            "--help" | "-h" => {
                print_key_help();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let path = key_file.ok_or("missing --key-file")?;
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing key file {}",
            path.display()
        ));
    }
    let material = ValidatorKeyMaterial::generate();
    material
        .write(&path)
        .map_err(|e| format!("write {}: {e:?}", path.display()))?;
    eprintln!(
        "wrote new validator key to {} (mode 0600 on Unix)",
        path.display()
    );
    eprintln!("export public keys for the genesis ceremony with:");
    eprintln!(
        "  qubit-node key export-pubkey --key-file {}",
        path.display()
    );
    Ok(())
}

pub fn print_key_help() {
    eprintln!(
        "qubit-node key — validator key management\n\n\
         Subcommands:\n  \
         key export-pubkey --key-file <path> [--id <N>]\n    \
         Print validator-set line (public keys only) for genesis ceremony.\n  \
         key generate --key-file <path>\n    \
         Generate a new random key file (refuses to overwrite).\n\n\
         The node also auto-generates --key-file on first startup if missing."
    );
}

/// Default key file when not overridden (matches deploy templates).
pub fn default_key_file() -> PathBuf {
    env::var("QUBIT_KEY_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/qubit/validator.key"))
}

/// Default validator-set path when not overridden.
pub fn default_validator_set_file() -> PathBuf {
    env::var("QUBIT_VALIDATOR_SET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/qubit/validator-set"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_mode_matches_validator_set() {
        let material = resolve_material(&KeyMode::dev(), 2).unwrap();
        let set = load_external_set(&KeyMode::dev()).unwrap().unwrap();
        set.assert_local_keys(2, &material.dsa.public, &material.kem.public)
            .unwrap();
    }

    #[test]
    fn missing_validator_set_file_yields_none() {
        let mode = KeyMode::File {
            key_file: PathBuf::from("does-not-exist.key"),
            validator_set: PathBuf::from("does-not-exist-set"),
            genesis: None,
        };
        assert!(load_external_set(&mode).unwrap().is_none());
    }

    #[test]
    fn generate_and_export_roundtrip() {
        let path = std::env::temp_dir().join(format!("qubit-export-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let material = ValidatorKeyMaterial::generate();
        material.write(&path).unwrap();
        let loaded = ValidatorKeyMaterial::load(&path).unwrap();
        assert_eq!(loaded.dsa.public, material.dsa.public);
        let _ = std::fs::remove_file(path);
    }
}
