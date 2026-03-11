// NEXUS Security Module — Zero Trust, E2E Encryption, MFA
// Every operation is authenticated. No implicit trust. Ever.

use anyhow::{Result, anyhow};
use ring::aead::{self, Aad, BoundKey, Nonce, NonceSequence, SealingKey, OpeningKey, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{rand_core::OsRng, SaltString};
use totp_rs::{Algorithm, TOTP, Secret};
use std::time::{SystemTime, UNIX_EPOCH};

/// Zero Trust identity — every actor must prove who they are
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NexusIdentity {
    pub id: String,
    pub role: Role,
    pub mfa_verified: bool,
    pub issued_at: u64,
    pub expires_at: u64,
    pub fingerprint: String,  // Request fingerprint for audit
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Role {
    ReadOnly,
    Operator,
    Admin,
    System,  // Internal NEXUS processes only
}

impl NexusIdentity {
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now > self.expires_at
    }

    pub fn can_execute_playbooks(&self) -> bool {
        matches!(self.role, Role::Operator | Role::Admin | Role::System)
            && self.mfa_verified
    }

    pub fn can_modify_config(&self) -> bool {
        matches!(self.role, Role::Admin | Role::System)
            && self.mfa_verified
    }
}

/// AES-256-GCM encryption for all sensitive data
pub struct NexusCrypto {
    rng: SystemRandom,
}

struct CounterNonce {
    value: u128,
}

impl CounterNonce {
    fn new() -> Self {
        Self { value: 0 }
    }
}

impl NonceSequence for CounterNonce {
    fn advance(&mut self) -> Result<Nonce, ring::error::Unspecified> {
        let mut nonce_bytes = [0u8; 12];
        let bytes = self.value.to_le_bytes();
        nonce_bytes[..12].copy_from_slice(&bytes[..12]);
        self.value += 1;
        Nonce::try_assume_unique_for_key(&nonce_bytes)
    }
}

impl NexusCrypto {
    pub fn new() -> Self {
        Self { rng: SystemRandom::new() }
    }

    /// Generate a cryptographically secure 256-bit key
    pub fn generate_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = Zeroizing::new(vec![0u8; 32]);
        self.rng.fill(key.as_mut_slice())
            .map_err(|_| anyhow!("Failed to generate secure key"))?;
        Ok(key)
    }

    /// Encrypt data with AES-256-GCM
    /// Returns: nonce (12 bytes) + ciphertext + tag
    pub fn encrypt(&self, plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>> {
        let unbound = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| anyhow!("Invalid key"))?;

        let mut nonce_bytes = [0u8; 12];
        self.rng.fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("Failed to generate nonce"))?;

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let nonce_seq = aead::RandomizedNonceKey::new(unbound, &self.rng)
            .map_err(|_| anyhow!("Nonce error"))?;

        // Prepend nonce to ciphertext for storage
        let mut output = nonce_bytes.to_vec();
        let mut in_out = plaintext.to_vec();

        // Use sealing key with manual nonce
        let unbound2 = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| anyhow!("Key error"))?;
        let mut sealing = SealingKey::new(unbound2, CounterNonce::new());
        sealing.seal_in_place_append_tag(Aad::empty(), &mut in_out)
            .map_err(|_| anyhow!("Encryption failed"))?;

        output.extend_from_slice(&in_out);
        Ok(output)
    }

    /// Decrypt data with AES-256-GCM
    pub fn decrypt<'a>(&self, ciphertext: &'a mut Vec<u8>, key: &[u8]) -> Result<&'a [u8]> {
        if ciphertext.len() < 12 {
            return Err(anyhow!("Ciphertext too short"));
        }

        let unbound = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| anyhow!("Invalid key"))?;
        let mut opening = OpeningKey::new(unbound, CounterNonce::new());

        let plaintext = opening.open_in_place(Aad::empty(), ciphertext)
            .map_err(|_| anyhow!("Decryption failed — data may be tampered"))?;

        Ok(plaintext)
    }

    /// Hash password with Argon2id (memory-hard, resistant to GPU attacks)
    pub fn hash_password(password: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let hash = argon2.hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow!("Password hashing failed: {}", e))?;
        Ok(hash.to_string())
    }

    /// Verify password against Argon2id hash
    pub fn verify_password(password: &str, hash: &str) -> Result<bool> {
        let parsed = PasswordHash::new(hash)
            .map_err(|e| anyhow!("Invalid hash: {}", e))?;
        Ok(Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
    }
}

/// TOTP-based MFA (compatible with Google Authenticator, Authy, etc.)
pub struct MfaManager;

impl MfaManager {
    /// Generate a new TOTP secret for a user
    pub fn generate_secret() -> Result<String> {
        let secret = Secret::generate_secret();
        Ok(secret.to_encoded().to_string())
    }

    /// Generate QR code URI for authenticator app setup
    pub fn generate_qr_uri(secret: &str, username: &str) -> Result<String> {
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret.to_string()).to_bytes()
                .map_err(|e| anyhow!("Secret error: {}", e))?,
            Some("NEXUS".to_string()),
            username.to_string(),
        ).map_err(|e| anyhow!("TOTP setup error: {}", e))?;

        Ok(totp.get_url())
    }

    /// Verify a TOTP code
    pub fn verify_code(secret: &str, code: &str) -> Result<bool> {
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret.to_string()).to_bytes()
                .map_err(|e| anyhow!("Secret error: {}", e))?,
            Some("NEXUS".to_string()),
            "user".to_string(),
        ).map_err(|e| anyhow!("TOTP error: {}", e))?;

        Ok(totp.check_current(code).unwrap_or(false))
    }
}

/// Zero Trust middleware — validates every single request
pub struct ZeroTrustGuard;

impl ZeroTrustGuard {
    /// Verify an identity token — ALWAYS verify, NEVER trust implicitly
    pub fn verify_identity(identity: &NexusIdentity) -> Result<()> {
        // 1. Check expiry
        if identity.is_expired() {
            return Err(anyhow!("Identity token expired — re-authentication required"));
        }

        // 2. MFA must be verified for any write operation
        if !identity.mfa_verified && identity.role != Role::ReadOnly {
            return Err(anyhow!("MFA verification required for this role"));
        }

        // 3. System role can only be used internally
        if identity.role == Role::System {
            return Err(anyhow!("System role cannot be used via API"));
        }

        Ok(())
    }

    /// Validate that an action is permitted for the given identity
    pub fn authorize(identity: &NexusIdentity, action: &str) -> Result<()> {
        Self::verify_identity(identity)?;

        let permitted = match action {
            "read_incidents" => true,
            "read_metrics" => true,
            "execute_playbook" => identity.can_execute_playbooks(),
            "modify_config" => identity.can_modify_config(),
            "create_user" => matches!(identity.role, Role::Admin),
            "delete_user" => matches!(identity.role, Role::Admin),
            "view_audit_logs" => matches!(identity.role, Role::Admin | Role::Operator),
            _ => false,
        };

        if !permitted {
            return Err(anyhow!(
                "Access denied: identity '{}' cannot perform '{}'",
                identity.id, action
            ));
        }

        Ok(())
    }
}
