//! Peers this node has met, remembered across restarts.
//!
//! Without this a restarted node knows only the addresses its operator typed,
//! so the network could not outlive those particular nodes.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use qubit_network::PeerInfo;

/// Remembered peers dialed at startup. The rest are learned again from these.
const MAX_REMEMBERED: usize = 32;

pub struct PeerFile {
    path: PathBuf,
    /// What the file holds, so that an unchanged list costs no write.
    saved: RefCell<String>,
}

impl PeerFile {
    pub fn in_dir(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("peers"),
            saved: RefCell::default(),
        }
    }

    /// Remembered peers. A missing file or a damaged line is not an error:
    /// this is a convenience, and the typed seeds still work without it.
    pub fn load(&self) -> Vec<PeerInfo> {
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| PeerInfo::parse(line).ok())
            .take(MAX_REMEMBERED)
            .collect()
    }

    /// Replace the file if the list changed, through a rename so a crash cannot leave half of it.
    pub fn save(&self, peers: &[PeerInfo]) {
        // Knowing nobody is no reason to forget who we knew.
        if peers.is_empty() {
            return;
        }
        let text: String = peers
            .iter()
            .take(MAX_REMEMBERED)
            .map(|p| format!("{}@{}\n", p.id, p.addr))
            .collect();
        if *self.saved.borrow() == text {
            return;
        }
        let tmp = self.path.with_extension("tmp");
        let saved = std::fs::write(&tmp, &text).and_then(|_| std::fs::rename(&tmp, &self.path));
        if let Err(error) = saved {
            tracing::warn!(%error, path = %self.path.display(), "could not save known peers");
        }
        // Remembered even on failure, or a full disk would log this every tick.
        *self.saved.borrow_mut() = text;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qubit_network::PeerId;

    #[test]
    fn peers_survive_a_restart_and_bad_lines_are_skipped() {
        let dir = std::env::temp_dir().join(format!("qubit-peer-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = PeerFile::in_dir(&dir);
        assert!(file.load().is_empty());

        let peer = PeerInfo::new(
            PeerId::from_validator(1),
            "203.0.113.5:9400".parse().unwrap(),
        );
        file.save(&[peer]);
        file.save(&[]);
        assert_eq!(file.load(), [peer]);

        let text = std::fs::read_to_string(&file.path).unwrap();
        std::fs::write(&file.path, format!("nonsense\n{text}")).unwrap();
        assert_eq!(file.load(), [peer]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
