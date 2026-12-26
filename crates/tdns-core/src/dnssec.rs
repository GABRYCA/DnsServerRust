//! DNSSEC zone signing (NSEC and NSEC3) for authoritative zones.
//!
//! Signed records are kept in an in-memory [`SigningOverlay`] instead of being
//! added to [`ZoneData`](crate::zone::ZoneData): hickory's text parser rejects
//! DNSKEY/RRSIG/NSEC records, so signed records could never be persisted to or
//! reloaded from a `.zone` file. The overlay is rebuilt from the unsigned zone
//! data plus the PKCS#8 private keys stored on disk, so `save()`/`export()`
//! naturally keep writing the unsigned zone.
//!
//! Key material lives only under `<zones.dir>/dnssec/<zone>/` as PKCS#8 DER
//! files (mode 0600 on Unix) plus a JSON metadata sidecar. It is never returned
//! through the API or written to logs.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::{
    error::{Error, Result},
    zone::ZoneData,
};
use aws_lc_rs::{
    encoding::AsDer,
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        Ed25519KeyPair, RsaKeyPair,
    },
};
use data_encoding::BASE32_DNSSEC;
use hickory_proto::{
    dnssec::{
        Algorithm, DnssecSigner, Nsec3HashAlgorithm, SigningKey, TBS,
        crypto::{EcdsaSigningKey, Ed25519SigningKey, RsaSigningKey},
        rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput},
    },
    rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber},
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use tdns_proto::name::NameExt;

/// TTL of the apex DNSKEY RRset and its RRSIG.
pub const DNSKEY_TTL: u32 = 3600;

/// Signature validity when the SOA expire field is zero (30 days).
const DEFAULT_SIG_VALIDITY: u32 = 2_592_000;

/// Minimum signature validity, whatever the SOA says.
const MIN_SIG_VALIDITY: u32 = 3_600;

/// Clock skew allowed on the inception side of every signature.
const SIG_SKEW: u32 = 3_600;

const META_FILE: &str = "meta.json";

/// Signing algorithm of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnssecAlgorithm {
    /// Ed25519 (algorithm 15), the default.
    Ed25519,
    /// ECDSA P-256 with SHA-256 (algorithm 13).
    EcdsaP256,
    /// ECDSA P-384 with SHA-384 (algorithm 14).
    EcdsaP384,
    /// RSA/SHA-256 (algorithm 8), 2048-bit keys.
    RsaSha256,
}

impl DnssecAlgorithm {
    /// Parse the API spelling of an algorithm.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "ed25519" => Some(Self::Ed25519),
            "ecdsa-p256" | "ecdsa_p256" | "ecdsap256" => Some(Self::EcdsaP256),
            "ecdsa-p384" | "ecdsa_p384" | "ecdsap384" => Some(Self::EcdsaP384),
            "rsa-sha256" | "rsa_sha256" | "rsasha256" | "rsa" => Some(Self::RsaSha256),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::RsaSha256 => "rsa-sha256",
        }
    }
}

impl fmt::Display for DnssecAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for DnssecAlgorithm {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Maximum NSEC3 iterations accepted when signing (upstream parity; the
/// validator allows up to 100 for foreign zones).
pub const MAX_SIGNING_NSEC3_ITERATIONS: u16 = 50;

/// Maximum NSEC3 salt length in bytes accepted when signing (upstream parity).
pub const MAX_NSEC3_SALT_LEN: usize = 32;

/// NSEC3 parameters of a zone (RFC 5155). The hash algorithm is always SHA-1
/// (algorithm 1), matching upstream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nsec3Params {
    pub iterations: u16,
    #[serde(with = "salt_hex")]
    pub salt: Vec<u8>,
    /// Opt-Out: insecure delegations (NS without DS) may be omitted from the
    /// chain. Disabled by default, as upstream.
    #[serde(default)]
    pub opt_out: bool,
}

mod salt_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(salt: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(salt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        hex::decode(text).map_err(serde::de::Error::custom)
    }
}

impl Nsec3Params {
    /// Parameters with a fresh random salt of `salt_len` bytes.
    pub fn random(iterations: u16, salt_len: usize, opt_out: bool) -> Result<Self> {
        if salt_len > MAX_NSEC3_SALT_LEN {
            return Err(Error::zone(format!(
                "NSEC3 salt length {salt_len} exceeds the maximum of {MAX_NSEC3_SALT_LEN} bytes"
            )));
        }
        let mut salt = vec![0u8; salt_len];
        if !salt.is_empty() {
            aws_lc_rs::rand::fill(&mut salt)
                .map_err(|error| Error::zone(format!("cannot generate NSEC3 salt: {error}")))?;
        }
        let params = Self {
            iterations,
            salt,
            opt_out,
        };
        params.validate()?;
        Ok(params)
    }

    /// Check the signing caps (iterations and salt length).
    pub fn validate(&self) -> Result<()> {
        if self.iterations > MAX_SIGNING_NSEC3_ITERATIONS {
            return Err(Error::zone(format!(
                "NSEC3 iterations {} exceeds the maximum of {MAX_SIGNING_NSEC3_ITERATIONS}",
                self.iterations
            )));
        }
        if self.salt.len() > MAX_NSEC3_SALT_LEN {
            return Err(Error::zone(format!(
                "NSEC3 salt length {} exceeds the maximum of {MAX_NSEC3_SALT_LEN} bytes",
                self.salt.len()
            )));
        }
        Ok(())
    }
}

/// Public NSEC3 parameters in a [`DnssecStatus`].
#[derive(Debug, Clone, Serialize)]
pub struct Nsec3Status {
    pub iterations: u16,
    pub salt: String,
    pub salt_length: usize,
    pub opt_out: bool,
}

impl From<&Nsec3Params> for Nsec3Status {
    fn from(params: &Nsec3Params) -> Self {
        Self {
            iterations: params.iterations,
            salt: hex::encode(&params.salt),
            salt_length: params.salt.len(),
            opt_out: params.opt_out,
        }
    }
}

/// Public DNSSEC state of a zone.
#[derive(Debug, Clone, Serialize)]
pub struct DnssecStatus {
    /// `"signed-nsec"`, `"signed-nsec3"` or `"unsigned"`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<DnssecAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ksk_keytag: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zsk_keytag: Option<u16>,
    /// NSEC3 parameters, present only for NSEC3-signed zones.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nsec3: Option<Nsec3Status>,
    /// A pre-publish ZSK rollover in progress, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollover: Option<RolloverStatus>,
}

impl DnssecStatus {
    pub fn unsigned() -> Self {
        Self {
            status: "unsigned".to_owned(),
            algorithm: None,
            ksk_keytag: None,
            zsk_keytag: None,
            nsec3: None,
            rollover: None,
        }
    }
}

/// The KSK/ZSK pair of one signed zone.
pub struct ZoneKeys {
    algorithm: DnssecAlgorithm,
    ksk: DnssecSigner,
    zsk: DnssecSigner,
    ksk_dnskey: DNSKEY,
    zsk_dnskey: DNSKEY,
    ksk_keytag: u16,
    zsk_keytag: u16,
    /// Pre-published ZSK during a rollover (RFC 6781 §4.1.1.1). While it is
    /// present the DNSKEY RRset carries both ZSKs; once `active` is set the
    /// new key signs every RRset and the old one only remains published.
    pending_zsk: Option<PendingZsk>,
}

/// A ZSK published ahead of use by a rollover.
struct PendingZsk {
    signer: DnssecSigner,
    dnskey: DNSKEY,
    keytag: u16,
    /// Whether this key already signs the zone.
    active: bool,
    /// Unix time the rollover started.
    started_unix: u64,
}

impl fmt::Debug for ZoneKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneKeys")
            .field("algorithm", &self.algorithm)
            .field("ksk_keytag", &self.ksk_keytag)
            .field("zsk_keytag", &self.zsk_keytag)
            .finish_non_exhaustive()
    }
}

impl ZoneKeys {
    pub fn algorithm(&self) -> DnssecAlgorithm {
        self.algorithm
    }

    pub fn ksk_keytag(&self) -> u16 {
        self.ksk_keytag
    }

    pub fn zsk_keytag(&self) -> u16 {
        self.zsk_keytag
    }

    /// The key tag of the ZSK that signs the zone: the pending one once a
    /// rollover has switched to it, otherwise the original.
    pub fn signing_zsk_keytag(&self) -> u16 {
        match &self.pending_zsk {
            Some(pending) if pending.active => pending.keytag,
            _ => self.zsk_keytag,
        }
    }

    /// The signer used for every RRset except the DNSKEY RRset.
    fn active_zsk(&self) -> &DnssecSigner {
        match &self.pending_zsk {
            Some(pending) if pending.active => &pending.signer,
            _ => &self.zsk,
        }
    }

    /// DNSKEY records covering every published ZSK (RFC 6781 §4.1.1.1 keeps
    /// the old key published while the new one is introduced).
    fn zsk_dnskeys(&self) -> Vec<&DNSKEY> {
        match &self.pending_zsk {
            Some(pending) => vec![&self.zsk_dnskey, &pending.dnskey],
            None => vec![&self.zsk_dnskey],
        }
    }

    /// Rollover state, when a pre-publish rollover is in progress.
    fn rollover_status(&self) -> Option<RolloverStatus> {
        self.pending_zsk.as_ref().map(|pending| RolloverStatus {
            phase: if pending.active {
                "signing".to_owned()
            } else {
                "published".to_owned()
            },
            new_zsk_keytag: pending.keytag,
            started_unix: pending.started_unix,
            old_zsk_keytag: self.zsk_keytag,
        })
    }
}
/// Records generated by signing a zone, kept out of [`ZoneData`](crate::zone::ZoneData).
///
/// It holds the apex DNSKEY RRset, one RRSIG per signed RRset and the complete
/// NSEC chain. It also keeps the [`ZoneKeys`] so a mutation can re-sign the
/// zone without going back to disk.
pub struct SigningOverlay {
    records: HashMap<Name, Vec<Record>>,
    nsecs: BTreeMap<Name, Record>,
    nsec3: Option<Arc<Nsec3Index>>,
    keys: Arc<ZoneKeys>,
    ksk_keytag: u16,
    zsk_keytag: u16,
}

/// Index of an NSEC3 chain by binary owner hash, in hash order (RFC 5155
/// §1.3). Built either by signing a primary zone or from the transferred
/// records of a secondary NSEC3 zone.
#[derive(Debug)]
pub struct Nsec3Index {
    iterations: u16,
    salt: Vec<u8>,
    /// Binary owner hash -> NSEC3 record.
    records: BTreeMap<Vec<u8>, Record>,
}

impl Nsec3Index {
    pub fn iterations(&self) -> u16 {
        self.iterations
    }

    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn params(&self) -> Nsec3Params {
        Nsec3Params {
            iterations: self.iterations,
            salt: self.salt.clone(),
            opt_out: self.records.values().any(nsec3_opt_out),
        }
    }

    /// The RFC 5155 iterated SHA-1 hash of `name` under this index's
    /// parameters (canonical wire form, lowercase).
    pub fn hash_name(&self, name: &Name) -> Option<Vec<u8>> {
        Nsec3HashAlgorithm::SHA1
            .hash(&self.salt, name, self.iterations)
            .ok()
            .map(|digest| digest.as_ref().to_vec())
    }

    /// The NSEC3 whose owner hash equals `hash`, if any.
    pub fn matching_hash(&self, hash: &[u8]) -> Option<&Record> {
        self.records.get(hash)
    }

    /// The NSEC3 owned (in hash space) by `name`, if it exists.
    pub fn matching_name(&self, name: &Name) -> Option<&Record> {
        let hash = self.hash_name(name)?;
        self.matching_hash(&hash)
    }

    /// The NSEC3 whose (owner, next) interval covers `hash`, wrapping.
    pub fn covering_hash(&self, hash: &[u8]) -> Option<&Record> {
        self.records
            .range(..hash.to_vec())
            .next_back()
            .map(|(_, record)| record)
            .or_else(|| self.records.values().next_back())
    }

    /// The NSEC3 covering `name`'s hash, if the chain is non-empty.
    pub fn covering_name(&self, name: &Name) -> Option<&Record> {
        let hash = self.hash_name(name)?;
        self.covering_hash(&hash)
    }

    /// Every NSEC3 record in the chain, in hash order.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.records.values()
    }

    /// Build an index from zone records (secondary of an NSEC3 zone). Returns
    /// `None` unless the apex carries a SHA-1 `NSEC3PARAM` within the
    /// validator iteration cap.
    pub fn from_zone_records(
        origin: &Name,
        records: &HashMap<Name, HashMap<RecordType, Vec<Record>>>,
    ) -> Option<Self> {
        let param_records = records
            .get(&origin.canonical())?
            .get(&RecordType::NSEC3PARAM)?;
        let mut params: Option<(u16, Vec<u8>)> = None;
        for record in param_records {
            if let RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)) = &record.data
                && param.hash_algorithm() == Nsec3HashAlgorithm::SHA1
                && param.iterations() <= crate::dnssec_validate::MAX_NSEC3_ITERATIONS
            {
                params = Some((param.iterations(), param.salt().to_vec()));
                break;
            }
        }
        let (iterations, salt) = params?;
        let mut index = BTreeMap::new();
        for (owner, types) in records {
            let Some(set) = types.get(&RecordType::NSEC3) else {
                continue;
            };
            let Some(label) = owner.iter().next() else {
                continue;
            };
            let Some(hash) = crate::dnssec_validate::base32hex_decode(label) else {
                continue;
            };
            if let Some(record) = set.first() {
                index.entry(hash).or_insert_with(|| record.clone());
            }
        }
        if index.is_empty() {
            return None;
        }
        Some(Self {
            iterations,
            salt,
            records: index,
        })
    }
}

/// Whether `record` is an NSEC3 with the Opt-Out bit set.
pub fn nsec3_opt_out(record: &Record) -> bool {
    matches!(&record.data, RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) if nsec3.opt_out())
}

impl fmt::Debug for SigningOverlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningOverlay")
            .field("algorithm", &self.keys.algorithm)
            .field("ksk_keytag", &self.ksk_keytag)
            .field("zsk_keytag", &self.zsk_keytag)
            .field("owners", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl SigningOverlay {
    pub fn algorithm(&self) -> DnssecAlgorithm {
        self.keys.algorithm()
    }

    pub fn ksk_keytag(&self) -> u16 {
        self.ksk_keytag
    }

    pub fn zsk_keytag(&self) -> u16 {
        self.zsk_keytag
    }

    pub fn keys(&self) -> &Arc<ZoneKeys> {
        &self.keys
    }

    pub fn status(&self) -> DnssecStatus {
        DnssecStatus {
            status: if self.nsec3.is_some() {
                "signed-nsec3"
            } else {
                "signed-nsec"
            }
            .to_owned(),
            algorithm: Some(self.algorithm()),
            ksk_keytag: Some(self.ksk_keytag),
            zsk_keytag: Some(self.zsk_keytag),
            nsec3: self.nsec3_params().map(|params| Nsec3Status::from(&params)),
            rollover: self.keys.rollover_status(),
        }
    }

    /// The NSEC3 chain index when this zone is NSEC3-signed.
    pub fn nsec3(&self) -> Option<&Arc<Nsec3Index>> {
        self.nsec3.as_ref()
    }

    /// The persisted NSEC3 parameters, when NSEC3-signed.
    pub fn nsec3_params(&self) -> Option<Nsec3Params> {
        self.nsec3.as_ref().map(|index| index.params())
    }

    /// Whether `name` is owned by the denial chain (an NSEC owner, or the
    /// hashed owner of an NSEC3). Used to keep synthetic owners uneditable.
    pub fn owns(&self, name: &Name) -> bool {
        if self.nsecs.contains_key(&name.canonical()) {
            return true;
        }
        self.nsec3
            .as_ref()
            .is_some_and(|index| index.matching_name(name).is_some())
            || self.records.get(&name.canonical()).is_some_and(|records| {
                records
                    .iter()
                    .any(|record| record.record_type() == RecordType::NSEC3)
            })
    }

    /// DNSSEC records to merge into a zone transfer (DNSKEY, RRSIG, NSEC,
    /// NSEC3, NSEC3PARAM) from every overlay owner.
    pub fn transfer_records(&self) -> impl Iterator<Item = Record> + '_ {
        self.records
            .values()
            .flatten()
            .filter(|record| {
                matches!(
                    record.record_type(),
                    RecordType::DNSKEY
                        | RecordType::RRSIG
                        | RecordType::NSEC
                        | RecordType::NSEC3
                        | RecordType::NSEC3PARAM
                )
            })
            .cloned()
    }

    /// Every overlay record at `name` (DNSKEY, NSEC and RRSIGs).
    pub fn records_at(&self, name: &Name) -> impl Iterator<Item = &Record> {
        self.records.get(&name.canonical()).into_iter().flatten()
    }

    /// Overlay records at `name` of one type.
    pub fn records_of(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> impl Iterator<Item = &Record> {
        self.records_at(name)
            .filter(move |record| record.record_type() == record_type)
    }

    /// The NSEC owned by `name`, if any.
    pub fn nsec_at(&self, name: &Name) -> Option<&Record> {
        self.nsecs.get(&name.canonical())
    }

    /// The NSEC whose (owner, next) interval covers `name`, wrapping around.
    pub fn covering_nsec(&self, name: &Name) -> Option<&Record> {
        let name = name.canonical();
        self.nsecs
            .range(..=name)
            .next_back()
            .map(|(_, record)| record)
            .or_else(|| self.nsecs.values().next_back())
    }
}

fn proto_error(error: impl fmt::Display) -> Error {
    Error::zone(format!("DNSSEC error: {error}"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Directory holding the keys of `origin`: `<zones.dir>/dnssec/<zone>-<hash>/`.
///
/// Dots and every other character outside `[a-z0-9-]` are replaced by `_` (the
/// "escaping" that keeps the root zone and hostile names from producing
/// `.`/`..` path components); the digest suffix keeps distinct origins from
/// colliding after that replacement.
pub fn key_dir(zone_dir: &Path, origin: &Name) -> PathBuf {
    let ascii = origin.to_ascii().to_ascii_lowercase();
    let readable: String = ascii
        .trim_end_matches('.')
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let label = if readable.is_empty() {
        "root".to_owned()
    } else {
        readable
    };
    let digest = hex::encode(Sha256::digest(ascii.as_bytes()));
    zone_dir
        .join("dnssec")
        .join(format!("{label}-{}", &digest[..16]))
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyMeta {
    algorithm: String,
    ksk_keytag: u16,
    zsk_keytag: u16,
    created_unix: u64,
    /// NSEC3 parameters; absent means NSEC signing (the default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nsec3: Option<Nsec3Params>,
    /// Pre-publish ZSK rollover in progress, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollover: Option<ZskRollover>,
}

/// Persisted state of a pre-publish ZSK rollover (RFC 6781 §4.1.1.1).
///
/// Phase 1 (`switched = false`): the new ZSK is published in the DNSKEY RRset
/// while the old one still signs, so validators learn it before it is used.
/// Phase 2 (`switched = true`): the new ZSK signs every RRset and the old one
/// stays published until [`retire_zsk_rollover`] removes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZskRollover {
    /// Key tag of the key being introduced.
    pub new_zsk_keytag: u16,
    /// Unix time the rollover started.
    pub started_unix: u64,
    /// Whether the new key already signs the zone.
    pub switched: bool,
}

/// One digest of a DNSKEY (DS record digest).
#[derive(Debug, Clone, Serialize)]
pub struct DnssecDigest {
    pub digest_type: String,
    pub digest_type_number: u8,
    pub digest: String,
}

/// DS information of one KSK (compat `/api/zones/dnssec/viewDS`).
#[derive(Debug, Clone, Serialize)]
pub struct DnssecDsRecord {
    pub key_tag: u16,
    pub algorithm: String,
    pub algorithm_number: u8,
    pub public_key: String,
    pub digests: Vec<DnssecDigest>,
}

/// Public view of a zone's rollover state.
#[derive(Debug, Clone, Serialize)]
pub struct RolloverStatus {
    /// `"published"` before the switch, `"signing"` after it.
    pub phase: String,
    pub new_zsk_keytag: u16,
    pub started_unix: u64,
    /// The key retiring once the rollover completes.
    pub old_zsk_keytag: u16,
}

/// Load the persisted NSEC3 parameters of the zone whose keys live in `dir`,
/// or `None` for an NSEC-signed (or unsigned) zone.
pub fn load_nsec3_params(dir: &Path) -> Result<Option<Nsec3Params>> {
    let meta_bytes = match fs::read(dir.join(META_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let meta: KeyMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|error| Error::zone(format!("invalid DNSSEC metadata: {error}")))?;
    Ok(meta.nsec3)
}

/// Persist (or clear, with `None`) the NSEC3 parameters of a signed zone.
/// Clearing converts the zone back to NSEC on its next signing.
pub fn set_nsec3_params(dir: &Path, params: Option<&Nsec3Params>) -> Result<()> {
    if let Some(params) = params {
        params.validate()?;
    }
    let meta_path = dir.join(META_FILE);
    let meta_bytes = fs::read(&meta_path)?;
    let mut meta: KeyMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|error| Error::zone(format!("invalid DNSSEC metadata: {error}")))?;
    meta.nsec3 = params.cloned();
    let meta_json = serde_json::to_vec_pretty(&meta)
        .map_err(|error| Error::zone(format!("cannot serialize DNSSEC metadata: {error}")))?;
    write_secret(&meta_path, &meta_json)
}

/// Load the key pair of a zone, or `None` when the zone has no keys.
pub fn load_keys(dir: &Path, origin: &Name) -> Result<Option<Arc<ZoneKeys>>> {
    let origin = origin.canonical();
    let meta_bytes = match fs::read(dir.join(META_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let meta: KeyMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|error| Error::zone(format!("invalid DNSSEC metadata: {error}")))?;
    let algorithm = DnssecAlgorithm::parse(&meta.algorithm)
        .ok_or_else(|| Error::zone(format!("unknown DNSSEC algorithm {:?}", meta.algorithm)))?;
    let ksk_pkcs8 = fs::read(dir.join(format!("ksk-{}.pk8", meta.ksk_keytag)))?;
    let zsk_pkcs8 = fs::read(dir.join(format!("zsk-{}.pk8", meta.zsk_keytag)))?;
    let (ksk, ksk_dnskey, ksk_keytag) = signer_from_pkcs8(&ksk_pkcs8, algorithm, true, &origin)?;
    let (zsk, zsk_dnskey, zsk_keytag) = signer_from_pkcs8(&zsk_pkcs8, algorithm, false, &origin)?;
    if (ksk_keytag, zsk_keytag) != (meta.ksk_keytag, meta.zsk_keytag) {
        return Err(Error::zone("DNSSEC key files do not match metadata"));
    }
    let pending_zsk = match &meta.rollover {
        Some(rollover) => {
            let bytes = fs::read(dir.join(format!("zsk-{}.pk8", rollover.new_zsk_keytag)))?;
            let (signer, dnskey, keytag) = signer_from_pkcs8(&bytes, algorithm, false, &origin)?;
            if keytag != rollover.new_zsk_keytag {
                return Err(Error::zone(
                    "DNSSEC rollover key file does not match metadata",
                ));
            }
            Some(PendingZsk {
                signer,
                dnskey,
                keytag,
                active: rollover.switched,
                started_unix: rollover.started_unix,
            })
        }
        None => None,
    };
    Ok(Some(Arc::new(ZoneKeys {
        algorithm,
        ksk,
        zsk,
        ksk_dnskey,
        zsk_dnskey,
        ksk_keytag,
        zsk_keytag,
        pending_zsk,
    })))
}

/// Generate a fresh KSK/ZSK pair and persist it under `dir`.
pub fn create_keys(dir: &Path, origin: &Name, algorithm: DnssecAlgorithm) -> Result<Arc<ZoneKeys>> {
    let origin = origin.canonical();
    let ksk_pkcs8 = generate_pkcs8(algorithm)?;
    let zsk_pkcs8 = generate_pkcs8(algorithm)?;
    let (ksk, ksk_dnskey, ksk_keytag) = signer_from_pkcs8(&ksk_pkcs8, algorithm, true, &origin)?;
    let (zsk, zsk_dnskey, zsk_keytag) = signer_from_pkcs8(&zsk_pkcs8, algorithm, false, &origin)?;
    if ksk_keytag == zsk_keytag {
        // Astronomically unlikely, but the file names would collide.
        return Err(Error::zone(
            "generated KSK and ZSK have the same key tag; retry",
        ));
    }

    fs::create_dir_all(dir)?;
    write_secret(&dir.join(format!("ksk-{ksk_keytag}.pk8")), &ksk_pkcs8)?;
    write_secret(&dir.join(format!("zsk-{zsk_keytag}.pk8")), &zsk_pkcs8)?;
    let meta = KeyMeta {
        algorithm: algorithm.as_str().to_owned(),
        ksk_keytag,
        zsk_keytag,
        created_unix: unix_now(),
        nsec3: None,
        rollover: None,
    };
    let meta_json = serde_json::to_vec_pretty(&meta)
        .map_err(|error| Error::zone(format!("cannot serialize DNSSEC metadata: {error}")))?;
    // Written last: its presence marks a complete key set.
    write_secret(&dir.join(META_FILE), &meta_json)?;

    Ok(Arc::new(ZoneKeys {
        algorithm,
        ksk,
        zsk,
        ksk_dnskey,
        zsk_dnskey,
        ksk_keytag,
        zsk_keytag,
        pending_zsk: None,
    }))
}

/// Read the key metadata of `dir`.
fn read_meta(dir: &Path) -> Result<KeyMeta> {
    let bytes = fs::read(dir.join(META_FILE))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| Error::zone(format!("invalid DNSSEC metadata: {error}")))
}

/// Persist the key metadata of `dir` atomically.
fn write_meta(dir: &Path, meta: &KeyMeta) -> Result<()> {
    let json = serde_json::to_vec_pretty(meta)
        .map_err(|error| Error::zone(format!("cannot serialize DNSSEC metadata: {error}")))?;
    write_secret(&dir.join(META_FILE), &json)
}

/// Publish a fresh ZSK for a pre-publish rollover (RFC 6781 §4.1.1.1).
///
/// The new key is added to the DNSKEY RRset while the current ZSK keeps
/// signing, so validators learn it before it is ever used to sign.
pub fn start_zsk_rollover(dir: &Path, origin: &Name) -> Result<RolloverStatus> {
    let origin = origin.canonical();
    let mut meta = read_meta(dir)?;
    if let Some(rollover) = &meta.rollover {
        return Err(Error::zone(format!(
            "zone {origin}: a ZSK rollover is already in progress (new key tag {})",
            rollover.new_zsk_keytag
        )));
    }
    let algorithm = DnssecAlgorithm::parse(&meta.algorithm)
        .ok_or_else(|| Error::zone(format!("unknown DNSSEC algorithm {:?}", meta.algorithm)))?;
    let pkcs8 = generate_pkcs8(algorithm)?;
    let (_, _dnskey, keytag) = signer_from_pkcs8(&pkcs8, algorithm, false, &origin)?;
    if keytag == meta.zsk_keytag || keytag == meta.ksk_keytag {
        return Err(Error::zone(
            "new ZSK collided with an existing key tag; retry",
        ));
    }
    write_secret(&dir.join(format!("zsk-{keytag}.pk8")), &pkcs8)?;
    let rollover = ZskRollover {
        new_zsk_keytag: keytag,
        started_unix: unix_now(),
        switched: false,
    };
    meta.rollover = Some(rollover.clone());
    write_meta(dir, &meta)?;
    Ok(RolloverStatus {
        phase: "published".to_owned(),
        new_zsk_keytag: rollover.new_zsk_keytag,
        started_unix: rollover.started_unix,
        old_zsk_keytag: meta.zsk_keytag,
    })
}

/// Switch signing to the pre-published ZSK while keeping both keys in the
/// DNSKEY RRset, so signatures cached under the old key still validate.
pub fn switch_zsk_rollover(dir: &Path, origin: &Name) -> Result<RolloverStatus> {
    let origin = origin.canonical();
    let mut meta = read_meta(dir)?;
    let mut rollover = meta
        .rollover
        .clone()
        .ok_or_else(|| Error::zone(format!("zone {origin}: no ZSK rollover in progress")))?;
    if rollover.switched {
        return Err(Error::zone(format!(
            "zone {origin}: the rollover already switched to key {}",
            rollover.new_zsk_keytag
        )));
    }
    rollover.switched = true;
    meta.rollover = Some(rollover.clone());
    write_meta(dir, &meta)?;
    Ok(RolloverStatus {
        phase: "signing".to_owned(),
        new_zsk_keytag: rollover.new_zsk_keytag,
        started_unix: rollover.started_unix,
        old_zsk_keytag: meta.zsk_keytag,
    })
}

/// Retire the old ZSK once every RRSIG it produced has expired, promoting the
/// rolled-in key to the zone's signing key.
pub fn retire_zsk_rollover(dir: &Path, origin: &Name) -> Result<RolloverStatus> {
    let origin = origin.canonical();
    let mut meta = read_meta(dir)?;
    let rollover = meta
        .rollover
        .clone()
        .ok_or_else(|| Error::zone(format!("zone {origin}: no ZSK rollover in progress")))?;
    if !rollover.switched {
        return Err(Error::zone(format!(
            "zone {origin}: switch to the new ZSK before retiring the old one"
        )));
    }
    let old_keytag = meta.zsk_keytag;
    meta.zsk_keytag = rollover.new_zsk_keytag;
    meta.rollover = None;
    write_meta(dir, &meta)?;
    // Best effort: a leftover key file is harmless once it is unreferenced.
    let _ = fs::remove_file(dir.join(format!("zsk-{old_keytag}.pk8")));
    Ok(RolloverStatus {
        phase: "retired".to_owned(),
        new_zsk_keytag: rollover.new_zsk_keytag,
        started_unix: rollover.started_unix,
        old_zsk_keytag: old_keytag,
    })
}

/// Abort a rollover before the switch, discarding the pre-published key.
pub fn abort_zsk_rollover(dir: &Path, origin: &Name) -> Result<RolloverStatus> {
    let origin = origin.canonical();
    let mut meta = read_meta(dir)?;
    let rollover = meta
        .rollover
        .clone()
        .ok_or_else(|| Error::zone(format!("zone {origin}: no ZSK rollover in progress")))?;
    if rollover.switched {
        return Err(Error::zone(format!(
            "zone {origin}: the rollover already switched to key {}; retire it instead",
            rollover.new_zsk_keytag
        )));
    }
    meta.rollover = None;
    write_meta(dir, &meta)?;
    let _ = fs::remove_file(dir.join(format!("zsk-{}.pk8", rollover.new_zsk_keytag)));
    Ok(RolloverStatus {
        phase: "aborted".to_owned(),
        new_zsk_keytag: rollover.new_zsk_keytag,
        started_unix: rollover.started_unix,
        old_zsk_keytag: meta.zsk_keytag,
    })
}

/// Current rollover state of the zone whose keys live in `dir`.
pub fn load_rollover(dir: &Path) -> Result<Option<RolloverStatus>> {
    let meta = match fs::read(dir.join(META_FILE)) {
        Ok(_) => read_meta(dir)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(meta.rollover.map(|rollover| RolloverStatus {
        phase: if rollover.switched {
            "signing".to_owned()
        } else {
            "published".to_owned()
        },
        new_zsk_keytag: rollover.new_zsk_keytag,
        started_unix: rollover.started_unix,
        old_zsk_keytag: meta.zsk_keytag,
    }))
}

fn generate_pkcs8(algorithm: DnssecAlgorithm) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let document = match algorithm {
        DnssecAlgorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&rng),
        DnssecAlgorithm::EcdsaP256 => {
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        }
        DnssecAlgorithm::EcdsaP384 => {
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
        }
        DnssecAlgorithm::RsaSha256 => {
            let pair = RsaKeyPair::generate(KeySize::Rsa2048)
                .map_err(|error| Error::zone(format!("cannot generate RSA key: {error}")))?;
            let document = pair
                .as_der()
                .map_err(|error| Error::zone(format!("cannot encode RSA key: {error}")))?;
            return Ok(document.as_ref().to_vec());
        }
    }
    .map_err(|error| Error::zone(format!("cannot generate {algorithm} key: {error}")))?;
    Ok(document.as_ref().to_vec())
}

fn signer_from_pkcs8(
    bytes: &[u8],
    algorithm: DnssecAlgorithm,
    ksk: bool,
    origin: &Name,
) -> Result<(DnssecSigner, DNSKEY, u16)> {
    let key: Box<dyn SigningKey> = match algorithm {
        DnssecAlgorithm::Ed25519 => {
            let pair = Ed25519KeyPair::from_pkcs8(bytes)
                .map_err(|error| Error::zone(format!("invalid Ed25519 private key: {error}")))?;
            Box::new(Ed25519SigningKey::from_ed25519(pair))
        }
        DnssecAlgorithm::EcdsaP256 => {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, bytes).map_err(
                |error| Error::zone(format!("invalid ECDSA P-256 private key: {error}")),
            )?;
            Box::new(EcdsaSigningKey::from_ecdsa(
                pair,
                Algorithm::ECDSAP256SHA256,
            ))
        }
        DnssecAlgorithm::EcdsaP384 => {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, bytes).map_err(
                |error| Error::zone(format!("invalid ECDSA P-384 private key: {error}")),
            )?;
            Box::new(EcdsaSigningKey::from_ecdsa(
                pair,
                Algorithm::ECDSAP384SHA384,
            ))
        }
        DnssecAlgorithm::RsaSha256 => {
            let document = PrivatePkcs8KeyDer::from(bytes);
            let key = RsaSigningKey::from_pkcs8(&document, Algorithm::RSASHA256)
                .map_err(|error| Error::zone(format!("invalid RSA private key: {error}")))?;
            Box::new(key)
        }
    };

    let public = key
        .to_public_key()
        .map_err(|error| proto_error(format!("cannot derive public key: {error}")))?;
    let dnskey = DNSKEY::new(true, ksk, false, public);
    let key_tag = dnskey
        .calculate_key_tag()
        .map_err(|error| proto_error(format!("cannot calculate key tag: {error}")))?;
    let signer = DnssecSigner::new(
        dnskey.clone(),
        key,
        origin.clone(),
        Duration::from_secs(u64::from(DEFAULT_SIG_VALIDITY)),
    );
    Ok((signer, dnskey, key_tag))
}

/// Write a file atomically (temp file + rename), mode 0600 on Unix.
pub(crate) fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&temp)?;
        handle.write_all(bytes)?;
        handle.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&temp, path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        Error::Io(error)
    })
}

/// Sign `data` with `keys` using NSEC proofs, producing the overlay records
/// for `origin`.
#[allow(dead_code)] // kept as the NSEC convenience used by tests/callers
pub(crate) fn sign_zone(
    origin: &Name,
    data: &ZoneData,
    keys: &Arc<ZoneKeys>,
    now: u32,
) -> Result<SigningOverlay> {
    sign_zone_with(origin, data, keys, None, now)
}

/// Sign `data` with `keys`, producing the overlay records for `origin`.
///
/// With `nsec3 = Some(params)` the denial chain is NSEC3 (RFC 5155);
/// otherwise it is NSEC (RFC 4034). The unsigned zone data is never modified.
/// `now` is the signature inception reference (Unix seconds).
pub(crate) fn sign_zone_with(
    origin: &Name,
    data: &ZoneData,
    keys: &Arc<ZoneKeys>,
    nsec3: Option<&Nsec3Params>,
    now: u32,
) -> Result<SigningOverlay> {
    let origin = origin.canonical();
    // APP records are private-type data for the DNS app pipeline and are
    // never signed (upstream rejects APP in signed zones at edit time; here
    // the signing operation is the last line of defence).
    if let Some((owner, _)) = data
        .records
        .iter()
        .find(|(_, types)| types.contains_key(&crate::apps::record::APP_RECORD_TYPE))
    {
        return Err(Error::zone(format!(
            "zone {origin} contains an APP record at {owner}; APP records cannot be DNSSEC signed"
        )));
    }
    let soa = data
        .soa()
        .ok_or_else(|| Error::zone(format!("zone {origin} has no SOA record")))?;
    let (expire, minimum) = match &soa.data {
        // hickory models the SOA expire field as `i32`.
        RData::SOA(soa) => (u32::try_from(soa.expire).unwrap_or(0), soa.minimum),
        _ => return Err(Error::zone("apex SOA record has the wrong type")),
    };

    // RFC 4035 §2.2: signatures must be valid for a couple of days at least;
    // we use twice the SOA expire time (30 days when unset), one hour minimum.
    // Inception is backdated one hour for clock skew.
    let validity = if expire == 0 {
        DEFAULT_SIG_VALIDITY
    } else {
        expire.saturating_mul(2)
    }
    .max(MIN_SIG_VALIDITY);
    let inception = now.wrapping_sub(SIG_SKEW);
    let expiration = inception.wrapping_add(validity);

    let delegations: HashSet<Name> = data
        .records
        .iter()
        .filter(|(name, types)| **name != origin && types.contains_key(&RecordType::NS))
        .map(|(name, _)| name.clone())
        .collect();

    let mut records: HashMap<Name, Vec<Record>> = HashMap::new();

    // Apex DNSKEY RRset, signed by the KSK. During a rollover every published
    // ZSK appears here so validators learn the new key before it signs.
    let mut dnskey_records = vec![Record::from_rdata(
        origin.clone(),
        DNSKEY_TTL,
        RData::DNSSEC(DNSSECRData::DNSKEY(keys.ksk_dnskey.clone())),
    )];
    for zsk_dnskey in keys.zsk_dnskeys() {
        dnskey_records.push(Record::from_rdata(
            origin.clone(),
            DNSKEY_TTL,
            RData::DNSSEC(DNSSECRData::DNSKEY(zsk_dnskey.clone())),
        ));
    }
    let dnskey_sig = sign_rrset(
        &origin,
        RecordType::DNSKEY,
        DNSKEY_TTL,
        &dnskey_records,
        &keys.ksk,
        inception,
        expiration,
    )?;
    let apex_records = records.entry(origin.clone()).or_default();
    apex_records.extend(dnskey_records);
    apex_records.push(dnskey_sig);

    // Every authoritative RRset: SOA and NS at the apex, all data at regular
    // names, only DS at delegation points (the delegation NS is not signed by
    // the parent). Glue below a cut is skipped entirely.
    for (owner, types) in &data.records {
        if is_below_delegation(owner, &delegations) {
            continue;
        }
        let at_delegation = delegations.contains(owner);
        for (record_type, rrset) in types {
            if matches!(
                record_type,
                RecordType::DNSKEY
                    | RecordType::RRSIG
                    | RecordType::NSEC
                    | RecordType::NSEC3
                    | RecordType::NSEC3PARAM
            ) {
                continue;
            }
            if at_delegation && *record_type != RecordType::DS {
                continue;
            }
            let ttl = rrset
                .iter()
                .map(|record| record.ttl)
                .min()
                .unwrap_or(soa.ttl)
                .max(1);
            let set: Vec<Record> = rrset
                .iter()
                .map(|record| Record::from_rdata(owner.clone(), ttl, record.data.clone()))
                .collect();
            let signature = sign_rrset(
                owner,
                *record_type,
                ttl,
                &set,
                keys.active_zsk(),
                inception,
                expiration,
            )?;
            let entry = records.entry(owner.clone()).or_default();
            entry.extend(set);
            entry.push(signature);
        }
    }

    let denial_ttl = if minimum == 0 {
        soa.ttl.max(1)
    } else {
        minimum
    };
    let (nsecs, nsec3_index) = match nsec3 {
        Some(params) => {
            params.validate()?;
            let index = sign_nsec3(
                &origin,
                data,
                keys,
                params,
                &delegations,
                denial_ttl,
                inception,
                expiration,
                &mut records,
            )?;
            (BTreeMap::new(), Some(index))
        }
        None => {
            let nsecs = sign_nsec(
                &origin,
                data,
                &delegations,
                denial_ttl,
                keys,
                inception,
                expiration,
                &mut records,
            )?;
            (nsecs, None)
        }
    };

    Ok(SigningOverlay {
        records,
        nsecs,
        nsec3: nsec3_index,
        keys: Arc::clone(keys),
        ksk_keytag: keys.ksk_keytag,
        zsk_keytag: keys.signing_zsk_keytag(),
    })
}

/// True for names strictly below a delegation point (glue and other
/// non-authoritative data of the parent zone).
fn is_below_delegation(name: &Name, delegations: &HashSet<Name>) -> bool {
    delegations
        .iter()
        .any(|delegation| name != delegation && name.is_subdomain_of(delegation))
}

/// Type bitmap of the NSEC owned by `owner`.
fn nsec_types(
    data: &ZoneData,
    owner: &Name,
    origin: &Name,
    delegations: &HashSet<Name>,
) -> Vec<RecordType> {
    let mut types = Vec::new();
    if let Some(rrsets) = data.records.get(owner) {
        let at_delegation = delegations.contains(owner);
        for record_type in rrsets.keys() {
            if at_delegation {
                if matches!(record_type, RecordType::NS | RecordType::DS) {
                    types.push(*record_type);
                }
            } else if !matches!(
                record_type,
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
            ) {
                types.push(*record_type);
            }
        }
    }
    if owner == origin {
        types.push(RecordType::DNSKEY);
    }
    types.push(RecordType::RRSIG);
    types.push(RecordType::NSEC);
    types.sort_by_key(|record_type| u16::from(*record_type));
    types.dedup();
    types
}

/// Build the NSEC chain (RFC 4034 §6.1 canonical order) over every existing
/// name minus glue below a cut, signing each NSEC with the ZSK.
#[allow(clippy::too_many_arguments)]
fn sign_nsec(
    origin: &Name,
    data: &ZoneData,
    delegations: &HashSet<Name>,
    ttl: u32,
    keys: &ZoneKeys,
    inception: u32,
    expiration: u32,
    records: &mut HashMap<Name, Vec<Record>>,
) -> Result<BTreeMap<Name, Record>> {
    let mut chain: Vec<Name> = data
        .existing
        .iter()
        .filter(|name| !is_below_delegation(name, delegations))
        .cloned()
        .collect();
    chain.sort();
    chain.dedup();
    if chain.is_empty() {
        chain.push(origin.clone());
    }
    let mut nsecs = BTreeMap::new();
    for (index, owner) in chain.iter().enumerate() {
        let next = chain
            .get(index + 1)
            .cloned()
            .unwrap_or_else(|| chain[0].clone());
        let types = nsec_types(data, owner, origin, delegations);
        let nsec = NSEC::new(next, types);
        let record = Record::from_rdata(owner.clone(), ttl, RData::DNSSEC(DNSSECRData::NSEC(nsec)));
        let signature = sign_rrset(
            owner,
            RecordType::NSEC,
            ttl,
            std::slice::from_ref(&record),
            keys.active_zsk(),
            inception,
            expiration,
        )?;
        let entry = records.entry(owner.clone()).or_default();
        entry.push(record.clone());
        entry.push(signature);
        nsecs.insert(owner.clone(), record);
    }
    Ok(nsecs)
}

/// The RFC 5155 iterated SHA-1 hash of `name` under `params`.
fn nsec3_hash(params: &Nsec3Params, name: &Name) -> Result<Vec<u8>> {
    Nsec3HashAlgorithm::SHA1
        .hash(&params.salt, name, params.iterations)
        .map(|digest| digest.as_ref().to_vec())
        .map_err(|error| proto_error(format!("cannot hash {name} for NSEC3: {error}")))
}

/// The owner name `<base32hex(hash)>.<origin>` of an NSEC3 record.
fn nsec3_owner_name(origin: &Name, hash: &[u8]) -> Result<Name> {
    let label = BASE32_DNSSEC.encode(hash).to_ascii_lowercase();
    Name::from_ascii(format!("{label}.{origin}"))
        .map_err(|error| proto_error(format!("invalid NSEC3 owner name: {error}")))
}

/// Type bitmap of the NSEC3 for `owner` (RFC 5155 §7.1): the types present at
/// the original owner. `NSEC3` itself never appears; `RRSIG` appears only
/// when at least one RRset at the owner is signed by this zone (an insecure
/// delegation or an empty non-terminal therefore has no `RRSIG` bit).
fn nsec3_types(
    data: &ZoneData,
    owner: &Name,
    origin: &Name,
    delegations: &HashSet<Name>,
) -> Vec<RecordType> {
    let mut types = Vec::new();
    let at_delegation = delegations.contains(owner);
    if let Some(rrsets) = data.records.get(owner) {
        for record_type in rrsets.keys() {
            if matches!(
                record_type,
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
            ) {
                continue;
            }
            if at_delegation && !matches!(record_type, RecordType::NS | RecordType::DS) {
                continue;
            }
            types.push(*record_type);
        }
    }
    if owner == origin {
        types.push(RecordType::DNSKEY);
        types.push(RecordType::NSEC3PARAM);
    }
    let only_referral_ns = at_delegation && types.iter().all(|t| *t == RecordType::NS);
    if !types.is_empty() && !only_referral_ns {
        types.push(RecordType::RRSIG);
    }
    types.sort_by_key(|record_type| u16::from(*record_type));
    types.dedup();
    types
}

/// Build and sign the NSEC3 chain (RFC 5155): one NSEC3 per authoritative
/// name (owners and empty non-terminals, minus glue below a cut), linked in
/// hashed-owner order, plus the apex `NSEC3PARAM`. With Opt-Out, insecure
/// delegations are omitted and every NSEC3 carries the Opt-Out bit.
#[allow(clippy::too_many_arguments)]
fn sign_nsec3(
    origin: &Name,
    data: &ZoneData,
    keys: &ZoneKeys,
    params: &Nsec3Params,
    delegations: &HashSet<Name>,
    ttl: u32,
    inception: u32,
    expiration: u32,
    records: &mut HashMap<Name, Vec<Record>>,
) -> Result<Arc<Nsec3Index>> {
    struct Entry {
        owner: Name,
        hash: Vec<u8>,
        types: Vec<RecordType>,
    }

    let mut entries: Vec<Entry> = Vec::new();
    for owner in &data.existing {
        if is_below_delegation(owner, delegations) {
            // RFC 5155 §7.1: non-authoritative data is not represented.
            continue;
        }
        if params.opt_out
            && delegations.contains(owner)
            && data
                .records
                .get(owner)
                .is_none_or(|types| !types.contains_key(&RecordType::DS))
        {
            // Opt-Out span: an insecure delegation needs no NSEC3.
            continue;
        }
        entries.push(Entry {
            hash: nsec3_hash(params, owner)?,
            types: nsec3_types(data, owner, origin, delegations),
            owner: owner.clone(),
        });
    }
    if entries.is_empty() {
        entries.push(Entry {
            hash: nsec3_hash(params, origin)?,
            types: nsec3_types(data, origin, origin, delegations),
            owner: origin.clone(),
        });
    }
    entries.sort_by(|a, b| a.hash.cmp(&b.hash));

    // Merge duplicate hashes for the same owner (defensive; ENTs are already
    // single entries). A collision between distinct owners aborts signing:
    // silently merging bitmaps could attribute one name's types to another.
    let mut merged: Vec<Entry> = Vec::with_capacity(entries.len());
    for entry in entries {
        match merged.last_mut() {
            Some(last) if last.hash == entry.hash => {
                if last.owner != entry.owner {
                    return Err(Error::zone(format!(
                        "NSEC3 hash collision between {} and {}; change the salt",
                        last.owner, entry.owner
                    )));
                }
                last.types.extend(entry.types);
                last.types
                    .sort_by_key(|record_type| u16::from(*record_type));
                last.types.dedup();
            }
            _ => merged.push(entry),
        }
    }

    let mut index_records: BTreeMap<Vec<u8>, Record> = BTreeMap::new();
    for (position, entry) in merged.iter().enumerate() {
        let next = merged[(position + 1) % merged.len()].hash.clone();
        let nsec3 = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            params.opt_out,
            params.iterations,
            params.salt.clone(),
            next,
            entry.types.clone(),
        )
        .map_err(|error| proto_error(format!("cannot build NSEC3: {error}")))?;
        let owner = nsec3_owner_name(origin, &entry.hash)?;
        let record =
            Record::from_rdata(owner.clone(), ttl, RData::DNSSEC(DNSSECRData::NSEC3(nsec3)));
        let signature = sign_rrset(
            &owner,
            RecordType::NSEC3,
            ttl,
            std::slice::from_ref(&record),
            keys.active_zsk(),
            inception,
            expiration,
        )?;
        let slot = records.entry(owner).or_default();
        slot.push(record.clone());
        slot.push(signature);
        index_records.insert(entry.hash.clone(), record);
    }

    // Apex NSEC3PARAM, flags always zero (RFC 5155 §4.1.2).
    let param = NSEC3PARAM::try_new(
        Nsec3HashAlgorithm::SHA1,
        false,
        params.iterations,
        params.salt.clone(),
    )
    .map_err(|error| proto_error(format!("cannot build NSEC3PARAM: {error}")))?;
    let param_record = Record::from_rdata(
        origin.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)),
    );
    let param_sig = sign_rrset(
        origin,
        RecordType::NSEC3PARAM,
        ttl,
        std::slice::from_ref(&param_record),
        keys.active_zsk(),
        inception,
        expiration,
    )?;
    let apex = records.entry(origin.clone()).or_default();
    apex.push(param_record);
    apex.push(param_sig);

    Ok(Arc::new(Nsec3Index {
        iterations: params.iterations,
        salt: params.salt.clone(),
        records: index_records,
    }))
}

fn sign_rrset(
    owner: &Name,
    record_type: RecordType,
    ttl: u32,
    rrset: &[Record],
    signer: &DnssecSigner,
    inception: u32,
    expiration: u32,
) -> Result<Record> {
    let input = SigInput {
        type_covered: record_type,
        algorithm: signer.key().algorithm(),
        num_labels: owner.num_labels(),
        original_ttl: ttl,
        sig_expiration: SerialNumber::new(expiration),
        sig_inception: SerialNumber::new(inception),
        key_tag: signer
            .calculate_key_tag()
            .map_err(|error| proto_error(format!("cannot calculate key tag: {error}")))?,
        signer_name: signer.signer_name().clone(),
    };
    let tbs = TBS::from_input(owner, DNSClass::IN, &input, rrset.iter()).map_err(|error| {
        proto_error(format!(
            "cannot canonicalize RRset {owner} {record_type}: {error}"
        ))
    })?;
    let signature = signer.sign(&tbs).map_err(|error| {
        proto_error(format!("cannot sign RRset {owner} {record_type}: {error}"))
    })?;
    Ok(Record::from_rdata(
        owner.clone(),
        ttl,
        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, signature))),
    ))
}

#[cfg(test)]
mod tests {
    use hickory_proto::dnssec::Verifier;

    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).expect("name")
    }

    const NOW: u32 = 1_700_000_000;

    fn zone_data(origin: &Name, extra: &str) -> ZoneData {
        let text = format!(
            "$ORIGIN {origin}\n$TTL 300\n@ IN SOA ns1.{origin} hostmaster.{origin} 2024010101 3600 600 604800 300\n@ IN NS ns1.{origin}\nns1 IN A 192.0.2.53\n{extra}"
        );
        let mut data = ZoneData::default();
        for record in crate::zone::parse_records(origin, &text).expect("records") {
            data.insert(record);
        }
        data.rebuild_existing(origin);
        data.validate(origin).expect("valid zone");
        data
    }

    fn dnskey_of(record: &Record) -> DNSKEY {
        match &record.data {
            RData::DNSSEC(DNSSECRData::DNSKEY(key)) => key.clone(),
            other => panic!("not a DNSKEY: {other:?}"),
        }
    }

    fn rrsig_of(overlay: &SigningOverlay, owner: &Name, covered: RecordType) -> RRSIG {
        overlay
            .records_of(owner, RecordType::RRSIG)
            .find_map(|record| match &record.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig)) if sig.input().type_covered == covered => {
                    Some(sig.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing RRSIG({covered}) at {owner}"))
    }

    fn nsec_of(record: &Record) -> NSEC {
        match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC(nsec)) => nsec.clone(),
            other => panic!("not an NSEC: {other:?}"),
        }
    }

    /// Verifies every RRSIG in the overlay against the DNSKEY RRset: the
    /// roundtrip proof that signing produced real, valid signatures.
    fn verify_overlay(data: &ZoneData, overlay: &SigningOverlay) -> usize {
        let origin = data
            .soa()
            .map(|record| record.name.canonical())
            .expect("origin");
        let dnskeys: Vec<DNSKEY> = overlay
            .records_of(&origin, RecordType::DNSKEY)
            .map(dnskey_of)
            .collect();
        assert!(
            dnskeys.len() >= 2,
            "expected at least a KSK and one ZSK, found {}",
            dnskeys.len()
        );

        let mut verified = 0;
        for (owner, records) in &overlay.records {
            for record in records {
                let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &record.data else {
                    continue;
                };
                let covered = sig.input().type_covered;
                let rrset: Vec<Record> = match covered {
                    RecordType::DNSKEY => overlay
                        .records_of(owner, RecordType::DNSKEY)
                        .cloned()
                        .collect(),
                    RecordType::NSEC => vec![overlay.nsec_at(owner).expect("nsec").clone()],
                    RecordType::NSEC3 => overlay
                        .records_of(owner, RecordType::NSEC3)
                        .cloned()
                        .collect(),
                    RecordType::NSEC3PARAM => overlay
                        .records_of(owner, RecordType::NSEC3PARAM)
                        .cloned()
                        .collect(),
                    _ => data
                        .records
                        .get(&owner.canonical())
                        .and_then(|types| types.get(&covered))
                        .cloned()
                        .unwrap_or_default(),
                };
                assert!(!rrset.is_empty(), "no RRset for {covered} at {owner}");
                let key = dnskeys
                    .iter()
                    .find(|key| key.calculate_key_tag().expect("tag") == sig.input().key_tag)
                    .unwrap_or_else(|| panic!("no DNSKEY for key tag {}", sig.input().key_tag));
                key.verify_rrsig(owner, DNSClass::IN, sig, rrset.iter())
                    .unwrap_or_else(|error| panic!("RRSIG({covered}) at {owner} failed: {error}"));
                verified += 1;
            }
        }
        verified
    }

    #[test]
    fn ed25519_overlay_signs_and_builds_nsec_chain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(
            &origin,
            "www 300 IN A 192.0.2.1\nmail 300 IN MX 10 mail.example.com.\n",
        );
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");

        // DNSKEY RRset with a KSK (257) and a ZSK (256).
        let dnskeys: Vec<DNSKEY> = overlay
            .records_of(&origin, RecordType::DNSKEY)
            .map(dnskey_of)
            .collect();
        assert!(
            dnskeys.len() >= 2,
            "expected at least a KSK and one ZSK, found {}",
            dnskeys.len()
        );
        assert!(dnskeys.iter().any(|key| key.flags() == 257));
        assert!(dnskeys.iter().any(|key| key.flags() == 256));
        assert!(dnskeys.iter().all(|key| key.zone_key()));

        // Cryptographic roundtrip: every RRSIG verifies with its DNSKEY.
        let verified = verify_overlay(&data, &overlay);
        assert!(verified >= 6, "only {verified} signatures verified");

        // NSEC chain: canonical order, next links, self-covering bitmaps.
        let owners: Vec<Name> = overlay.nsecs.keys().cloned().collect();
        assert_eq!(owners.first(), Some(&origin), "apex sorts first");
        for (index, (owner, record)) in overlay.nsecs.iter().enumerate() {
            let nsec = nsec_of(record);
            let expected = owners.get(index + 1).unwrap_or(&owners[0]);
            assert_eq!(nsec.next_domain_name(), expected, "next of {owner}");
            let bitmap: Vec<RecordType> = nsec.type_bit_maps().collect();
            assert!(bitmap.contains(&RecordType::RRSIG));
            assert!(bitmap.contains(&RecordType::NSEC));
            if owner == &origin {
                assert!(bitmap.contains(&RecordType::DNSKEY));
                assert!(bitmap.contains(&RecordType::SOA));
            }
        }

        // Signature timing: one hour backdated, twice the SOA expire.
        let sig = rrsig_of(&overlay, &origin, RecordType::SOA);
        let inception = sig.input().sig_inception.get();
        let expiration = sig.input().sig_expiration.get();
        assert!((NOW - 3601..=NOW - 3599).contains(&inception));
        assert_eq!(expiration.wrapping_sub(inception), 2 * 604_800);

        // Covering NSEC lookup used by negative answers.
        let missing = name("nope.example.com.");
        let covering = overlay.covering_nsec(&missing).expect("covering nsec");
        let nsec = nsec_of(covering);
        assert!(covering.name < missing);
        assert!(&missing < nsec.next_domain_name());
        // Names after the last owner wrap to the apex.
        let after = name("zzz.example.com.");
        let covering = nsec_of(overlay.covering_nsec(&after).expect("covering nsec"));
        assert_eq!(covering.next_domain_name(), &origin);
    }

    #[test]
    fn ecdsa_p256_overlay_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(&origin, "www 300 IN A 192.0.2.1\n");
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::EcdsaP256).expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        let dnskeys: Vec<DNSKEY> = overlay
            .records_of(&origin, RecordType::DNSKEY)
            .map(dnskey_of)
            .collect();
        assert!(
            dnskeys
                .iter()
                .all(|key| key.algorithm() == Algorithm::ECDSAP256SHA256)
        );
        assert!(verify_overlay(&data, &overlay) >= 4);
    }

    #[test]
    fn delegation_ns_is_not_signed_but_ds_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(
            &origin,
            "sub 300 IN NS ns1.sub\nsub 300 IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\nns1.sub 300 IN A 192.0.2.40\n",
        );
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        verify_overlay(&data, &overlay);

        let sub = name("sub.example.com.");
        let types = |record_type| {
            overlay
                .records_at(&sub)
                .filter(|record| record.record_type() == record_type)
                .count()
        };
        assert_eq!(types(RecordType::NS), 0, "delegation NS must not be signed");
        assert_eq!(types(RecordType::DS), 1);
        assert!(overlay.nsec_at(&sub).is_some());
        // Glue below the cut is not part of the NSEC chain.
        assert!(overlay.nsec_at(&name("ns1.sub.example.com.")).is_none());
    }

    #[test]
    fn ecdsa_p384_overlay_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(&origin, "www 300 IN A 192.0.2.1\n");
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::EcdsaP384).expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        let dnskeys: Vec<DNSKEY> = overlay
            .records_of(&origin, RecordType::DNSKEY)
            .map(dnskey_of)
            .collect();
        assert!(
            dnskeys
                .iter()
                .all(|key| key.algorithm() == Algorithm::ECDSAP384SHA384)
        );
        assert!(verify_overlay(&data, &overlay) >= 4);
    }

    #[test]
    fn rsa_sha256_overlay_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(&origin, "www 300 IN A 192.0.2.1\n");
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::RsaSha256).expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        let dnskeys: Vec<DNSKEY> = overlay
            .records_of(&origin, RecordType::DNSKEY)
            .map(dnskey_of)
            .collect();
        assert!(
            dnskeys
                .iter()
                .all(|key| key.algorithm() == Algorithm::RSASHA256)
        );
        assert!(verify_overlay(&data, &overlay) >= 4);
    }

    #[test]
    fn new_algorithms_roundtrip_through_disk() {
        for algorithm in [DnssecAlgorithm::EcdsaP384, DnssecAlgorithm::RsaSha256] {
            let dir = tempfile::tempdir().expect("tempdir");
            let origin = name("example.com.");
            let keys = create_keys(dir.path(), &origin, algorithm).expect("keys");
            let loaded = load_keys(dir.path(), &origin)
                .expect("load")
                .expect("keys after reload");
            assert_eq!(loaded.algorithm(), algorithm);
            assert_eq!(loaded.ksk_keytag(), keys.ksk_keytag());
            assert_eq!(loaded.zsk_keytag(), keys.zsk_keytag());
            // The reloaded keys still produce a verifiable overlay.
            let data = zone_data(&origin, "www 300 IN A 192.0.2.1\n");
            let overlay = sign_zone(&origin, &data, &loaded, NOW).expect("sign");
            assert!(verify_overlay(&data, &overlay) >= 4);
        }
    }

    #[test]
    fn algorithm_names_parse_and_normalise() {
        for (spelling, algorithm) in [
            ("ed25519", DnssecAlgorithm::Ed25519),
            ("ecdsa-p256", DnssecAlgorithm::EcdsaP256),
            ("ECDSA_P384", DnssecAlgorithm::EcdsaP384),
            ("ecdsap384", DnssecAlgorithm::EcdsaP384),
            ("rsa-sha256", DnssecAlgorithm::RsaSha256),
            ("RSASHA256", DnssecAlgorithm::RsaSha256),
        ] {
            assert_eq!(
                DnssecAlgorithm::parse(spelling),
                Some(algorithm),
                "{spelling} did not parse"
            );
        }
        assert_eq!(DnssecAlgorithm::parse("rsa-sha1"), None);
        assert_eq!(DnssecAlgorithm::parse("ecdsa-p521"), None);
        assert_eq!(DnssecAlgorithm::EcdsaP384.as_str(), "ecdsa-p384");
        assert_eq!(DnssecAlgorithm::RsaSha256.as_str(), "rsa-sha256");
    }

    #[test]
    fn zsk_rollover_publishes_switches_and_retires() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(&origin, "www 300 IN A 192.0.2.1\n");
        let original = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let old_zsk = original.zsk_keytag();

        // Phase 1: the new ZSK is published but the old one still signs.
        let started = start_zsk_rollover(dir.path(), &origin).expect("start");
        assert_eq!(started.phase, "published");
        assert_eq!(started.old_zsk_keytag, old_zsk);
        let new_zsk = started.new_zsk_keytag;
        assert_ne!(new_zsk, old_zsk);
        let published = load_keys(dir.path(), &origin).expect("load").expect("keys");
        let overlay = sign_zone(&origin, &data, &published, NOW).expect("sign");
        assert_eq!(overlay.records_of(&origin, RecordType::DNSKEY).count(), 3);
        assert_eq!(overlay.zsk_keytag(), old_zsk);
        assert!(verify_overlay(&data, &overlay) >= 4);

        // Phase 2: signing moves to the new key, both stay published.
        let switched = switch_zsk_rollover(dir.path(), &origin).expect("switch");
        assert_eq!(switched.phase, "signing");
        let signing = load_keys(dir.path(), &origin).expect("load").expect("keys");
        let overlay = sign_zone(&origin, &data, &signing, NOW).expect("sign");
        assert_eq!(overlay.records_of(&origin, RecordType::DNSKEY).count(), 3);
        assert_eq!(overlay.zsk_keytag(), new_zsk);
        assert!(verify_overlay(&data, &overlay) >= 4);

        // Phase 3: the old key is dropped and the new one becomes the ZSK.
        let retired = retire_zsk_rollover(dir.path(), &origin).expect("retire");
        assert_eq!(retired.phase, "retired");
        let final_keys = load_keys(dir.path(), &origin).expect("load").expect("keys");
        assert_eq!(final_keys.zsk_keytag(), new_zsk);
        assert_eq!(final_keys.ksk_keytag(), original.ksk_keytag());
        let overlay = sign_zone(&origin, &data, &final_keys, NOW).expect("sign");
        assert_eq!(overlay.records_of(&origin, RecordType::DNSKEY).count(), 2);
        assert!(verify_overlay(&data, &overlay) >= 4);
        // The rollover state is gone and the retired key file is removed.
        assert!(load_rollover(dir.path()).expect("rollover").is_none());
        assert!(!dir.path().join(format!("zsk-{old_zsk}.pk8")).exists());
    }

    #[test]
    fn zsk_rollover_abort_discards_the_new_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let original = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let started = start_zsk_rollover(dir.path(), &origin).expect("start");
        let new_zsk = started.new_zsk_keytag;
        assert!(dir.path().join(format!("zsk-{new_zsk}.pk8")).exists());

        let aborted = abort_zsk_rollover(dir.path(), &origin).expect("abort");
        assert_eq!(aborted.phase, "aborted");
        assert!(load_rollover(dir.path()).expect("rollover").is_none());
        assert!(!dir.path().join(format!("zsk-{new_zsk}.pk8")).exists());
        // The original key is still the signing key.
        let keys = load_keys(dir.path(), &origin).expect("load").expect("keys");
        assert_eq!(keys.zsk_keytag(), original.zsk_keytag());
    }

    #[test]
    fn zsk_rollover_phases_are_ordered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");

        // Nothing to switch, retire or abort before a rollover starts.
        assert!(switch_zsk_rollover(dir.path(), &origin).is_err());
        assert!(retire_zsk_rollover(dir.path(), &origin).is_err());
        assert!(abort_zsk_rollover(dir.path(), &origin).is_err());

        start_zsk_rollover(dir.path(), &origin).expect("start");
        // A second start is refused while one is in progress.
        assert!(start_zsk_rollover(dir.path(), &origin).is_err());
        // Retiring before the switch is refused.
        assert!(retire_zsk_rollover(dir.path(), &origin).is_err());

        switch_zsk_rollover(dir.path(), &origin).expect("switch");
        // Switching twice and aborting after the switch are refused.
        assert!(switch_zsk_rollover(dir.path(), &origin).is_err());
        assert!(abort_zsk_rollover(dir.path(), &origin).is_err());

        retire_zsk_rollover(dir.path(), &origin).expect("retire");
        assert!(load_rollover(dir.path()).expect("rollover").is_none());
    }

    #[test]
    fn zsk_rollover_state_survives_a_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(&origin, "www 300 IN A 192.0.2.1\n");
        create_keys(dir.path(), &origin, DnssecAlgorithm::EcdsaP256).expect("keys");
        let started = start_zsk_rollover(dir.path(), &origin).expect("start");

        // A fresh load (as after a restart) still publishes both keys.
        let status = load_rollover(dir.path())
            .expect("rollover")
            .expect("in progress");
        assert_eq!(status.new_zsk_keytag, started.new_zsk_keytag);
        assert_eq!(status.phase, "published");
        let keys = load_keys(dir.path(), &origin).expect("load").expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        assert_eq!(overlay.records_of(&origin, RecordType::DNSKEY).count(), 3);
        assert!(verify_overlay(&data, &overlay) >= 4);

        // And it keeps honouring the switched phase after a reload.
        switch_zsk_rollover(dir.path(), &origin).expect("switch");
        let keys = load_keys(dir.path(), &origin).expect("load").expect("keys");
        let overlay = sign_zone(&origin, &data, &keys, NOW).expect("sign");
        assert_eq!(overlay.zsk_keytag(), started.new_zsk_keytag);
        assert!(verify_overlay(&data, &overlay) >= 4);
    }

    #[test]
    fn keys_roundtrip_through_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::EcdsaP256).expect("keys");
        let loaded = load_keys(dir.path(), &origin).expect("load").expect("keys");
        assert_eq!(loaded.algorithm(), DnssecAlgorithm::EcdsaP256);
        assert_eq!(loaded.ksk_keytag(), keys.ksk_keytag());
        assert_eq!(loaded.zsk_keytag(), keys.zsk_keytag());

        let empty = tempfile::tempdir().expect("tempdir");
        assert!(load_keys(empty.path(), &origin).expect("load").is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for entry in std::fs::read_dir(dir.path()).expect("dir") {
                let entry = entry.expect("entry");
                let mode = entry.metadata().expect("meta").permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{}", entry.path().display());
            }
        }
    }

    #[test]
    fn key_dir_stays_inside_the_zone_dir() {
        let zone_dir = Path::new("zones");
        let evil = Name::from_labels(vec![&b".."[..], &b".."[..], &b"etc"[..]]).expect("name");
        let dir = key_dir(zone_dir, &evil);
        assert!(dir.starts_with(zone_dir.join("dnssec")));
        let label = dir
            .file_name()
            .expect("label")
            .to_string_lossy()
            .to_string();
        assert!(!label.contains(".."));
        assert!(!label.contains('/'));
        assert!(!label.contains('\\'));

        let root = key_dir(zone_dir, &Name::root());
        assert!(root.starts_with(zone_dir.join("dnssec")));
        assert_ne!(root, key_dir(zone_dir, &evil));
    }

    #[test]
    fn nsec3_hash_matches_rfc5155_vectors() {
        // RFC 5155 Appendix A: salt AA BB CC DD, 12 iterations.
        let params = Nsec3Params {
            iterations: 12,
            salt: vec![0xaa, 0xbb, 0xcc, 0xdd],
            opt_out: false,
        };
        for (owner, expected) in [
            ("example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
            ("x.w.example.", "b4um86eghhds6nea196smvmlo4ors995"),
            ("c.x.w.example.", "0va5bpr2ou0vk0lbqeeljri88laipsfh"),
            ("*.x.w.example.", "92pqneegtaue7pjatc3l3qnk738c6v5m"),
        ] {
            let hash = nsec3_hash(&params, &name(owner)).expect("hash");
            assert_eq!(
                BASE32_DNSSEC.encode(&hash).to_ascii_lowercase(),
                expected,
                "hash of {owner}"
            );
        }
    }

    fn nsec3_record_of(record: &Record) -> NSEC3 {
        match &record.data {
            RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => nsec3.clone(),
            other => panic!("not an NSEC3: {other:?}"),
        }
    }

    #[test]
    fn nsec3_overlay_builds_closed_chain_and_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(
            &origin,
            "www 300 IN A 192.0.2.1\n\
             sub 300 IN NS ns1.sub\n\
             ns1.sub 300 IN A 192.0.2.40\n\
             *.wild 300 IN A 192.0.2.9\n",
        );
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let params = Nsec3Params {
            iterations: 0,
            salt: vec![0xaa, 0xbb, 0xcc, 0xdd],
            opt_out: false,
        };
        let overlay =
            sign_zone_with(&origin, &data, &keys, Some(&params), NOW).expect("sign nsec3");

        assert_eq!(overlay.status().status, "signed-nsec3");
        assert!(
            overlay.nsec_at(&origin).is_none(),
            "NSEC3 zones have no NSEC chain"
        );
        let index = overlay.nsec3().expect("nsec3 index").clone();
        // example.com, ns1, www, sub, *.wild, wild (ENT) = 6; glue ns1.sub excluded.
        assert_eq!(index.len(), 6, "one NSEC3 per authoritative name");
        assert!(index.matching_name(&name("www.example.com.")).is_some());
        assert!(index.matching_name(&name("wild.example.com.")).is_some());
        assert!(index.matching_name(&name("ns1.sub.example.com.")).is_none());

        // Closed chain in hash order, wrapping to the first hash.
        let chain: Vec<&Record> = index.records().collect();
        let hashes: Vec<Vec<u8>> = chain
            .iter()
            .map(|record| {
                crate::dnssec_validate::base32hex_decode(record.name.iter().next().expect("label"))
                    .expect("hash")
            })
            .collect();
        let mut sorted = hashes.clone();
        sorted.sort();
        assert_eq!(hashes, sorted);
        for (position, record) in chain.iter().enumerate() {
            let expected = &hashes[(position + 1) % hashes.len()];
            assert_eq!(
                nsec3_record_of(record).next_hashed_owner_name(),
                expected.as_slice()
            );
        }

        // Apex bitmap carries NSEC3PARAM but never NSEC3; an insecure
        // delegation has NS without RRSIG.
        let apex = nsec3_record_of(index.matching_name(&origin).expect("apex"));
        assert!(apex.type_set().contains(RecordType::NSEC3PARAM));
        assert!(!apex.type_set().contains(RecordType::NSEC3));
        let sub = nsec3_record_of(index.matching_name(&name("sub.example.com.")).expect("sub"));
        assert!(sub.type_set().contains(RecordType::NS));
        assert!(!sub.type_set().contains(RecordType::DS));
        assert!(!sub.type_set().contains(RecordType::RRSIG));

        // NSEC3PARAM at the apex, correctly signed.
        let param = overlay
            .records_of(&origin, RecordType::NSEC3PARAM)
            .next()
            .expect("nsec3param");
        match &param.data {
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)) => {
                assert_eq!(param.iterations(), 0);
                assert_eq!(param.salt(), &[0xaa, 0xbb, 0xcc, 0xdd]);
            }
            other => panic!("not NSEC3PARAM: {other:?}"),
        }
        let verified = verify_overlay(&data, &overlay);
        assert!(verified >= 8, "only {verified} signatures verified");

        // Covering lookup for a missing name.
        let missing = name("nope.example.com.");
        let covering = index.covering_name(&missing).expect("covering");
        let target = index.hash_name(&missing).expect("target");
        let owner_hash =
            crate::dnssec_validate::base32hex_decode(covering.name.iter().next().expect("label"))
                .expect("owner hash");
        assert_ne!(owner_hash, target);
    }

    #[test]
    fn nsec3_opt_out_omits_insecure_delegations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        let data = zone_data(
            &origin,
            "www 300 IN A 192.0.2.1\nsub 300 IN NS ns1.sub\nns1.sub 300 IN A 192.0.2.40\n",
        );
        let keys = create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        let params = Nsec3Params {
            iterations: 0,
            salt: vec![0x01],
            opt_out: true,
        };
        let overlay =
            sign_zone_with(&origin, &data, &keys, Some(&params), NOW).expect("sign opt-out");
        let index = overlay.nsec3().expect("index");
        assert!(index.matching_name(&name("sub.example.com.")).is_none());
        assert!(index.records().all(nsec3_opt_out));
        // The omitted delegation is covered by an opt-out record.
        assert!(index.covering_name(&name("sub.example.com.")).is_some());
    }

    #[test]
    fn nsec3_params_persist_in_key_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let origin = name("example.com.");
        create_keys(dir.path(), &origin, DnssecAlgorithm::Ed25519).expect("keys");
        assert_eq!(load_nsec3_params(dir.path()).expect("load"), None);
        let params = Nsec3Params {
            iterations: 3,
            salt: vec![0xaa, 0xbb],
            opt_out: true,
        };
        set_nsec3_params(dir.path(), Some(&params)).expect("set");
        assert_eq!(
            load_nsec3_params(dir.path()).expect("load"),
            Some(params.clone())
        );
        set_nsec3_params(dir.path(), None).expect("clear");
        assert_eq!(load_nsec3_params(dir.path()).expect("load"), None);
        // Caps are enforced.
        let bad = Nsec3Params {
            iterations: 51,
            salt: Vec::new(),
            opt_out: false,
        };
        assert!(bad.validate().is_err());
        assert!(Nsec3Params::random(0, 33, false).is_err());
    }
}
