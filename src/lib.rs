#![no_std]

// Importation depuis la dépendance locale curve25519-dalek
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use panoptic_abi::{scrub_bytes, PanopticError, Pubkey32, StealthTransport, BLOCK_SIZE};

// DKSAP // L'OMBRE
// Dual-Key Stealth Address Protocol

// Un point sur la courbe elliptique Ed25519 (Clé publique)
pub struct PublicKey(pub EdwardsPoint);

// Un scalaire (Clé privée / secret éphémère)
pub struct SecretKey(pub Scalar);

// Le meta-registre du destinataire (Visionnage + Dépense)
pub struct StealthMetaAddress {
    pub view_pubkey: PublicKey,
    pub spend_pubkey: PublicKey,
}

impl StealthMetaAddress {
    /// La projection de l'ombre
    /// Génère une adresse éphémère : P = H(r * V) * G + S
    pub fn generate_stealth_address(&self, ephemeral_privkey: &SecretKey) -> PublicKey {
        // 1. Le Secret Partagé (Diffie-Hellman) ; D = r * V
        // r = ephemeral_privkey, V = self.view_pubkey.0
        let shared_secret = ephemeral_privkey.0 * self.view_pubkey.0;

        // 2. Le Facteur de Hachage : F = H(D)
        // (Simulation de H() pour préserver le no_std strict temporairement)
        let f = Scalar::from_bytes_mod_order(shared_secret.compress().to_bytes());

        // 3. Le point de Dérivation : F = f * G
        // G étant le point de base universel Ed25519
        let f_point = f * ED25519_BASEPOINT_POINT;

        // 4. L'Adresse Furtive Finale : P = F + S
        // S = self .spend_pubkey.0
        let p = f_point + self.spend_pubkey.0;

        PublicKey(p)
    }
}

/// Routeur opaque no_std raccorde a `panoptic_abi::StealthTransport`.
pub struct StealthRouter {
    meta: StealthMetaAddress,
    route_active: bool,
    dispatched_count: u64,
    last_len: usize,
    last_hop: Pubkey32,
    staging: [u8; BLOCK_SIZE],
}

impl StealthRouter {
    #[must_use]
    pub fn new(meta: StealthMetaAddress) -> Self {
        Self {
            meta,
            route_active: true,
            dispatched_count: 0,
            last_len: 0,
            last_hop: Pubkey32::zeroed(),
            staging: [0u8; BLOCK_SIZE],
        }
    }

    pub fn set_active(&mut self, active: bool) {
        self.route_active = active;
    }

    #[must_use]
    pub fn dispatched_count(&self) -> u64 {
        self.dispatched_count
    }

    #[must_use]
    pub fn last_hop(&self) -> Pubkey32 {
        self.last_hop
    }

    #[must_use]
    pub fn last_envelope(&self) -> &[u8] {
        &self.staging[..self.last_len]
    }

    pub fn purge(&mut self) {
        scrub_bytes(&mut self.staging);
        scrub_bytes(&mut self.last_hop.0);
        self.last_len = 0;
    }
}

impl StealthTransport for StealthRouter {
    fn dispatch_opaque(&mut self, envelope_bytes: &[u8]) -> Result<(),  PanopticError> {
        if !self.route_active || envelope_bytes.is_empty() {
            return Err(PanopticError::RouteUnavailable);
        }
        if envelope_bytes.len() > BLOCK_SIZE {
            return Err(PanopticError::BufferTooSmall);
        }

        scrub_bytes(&mut self.staging);
        self.staging[..envelope_bytes.len()].copy_from_slice(envelope_bytes);
        self.last_len = envelope_bytes.len();

        let mut seed = [0xA5u8; 32];
        for (i, &b) in self.dispatched_count.to_le_bytes(). iter().enumerate() {
            seed[i] ^= b;
        }
        for (i, &b) in envelope_bytes.iter().enumerate() {
            seed[i % 32] ^= b;
        }
        let hop_secret = SecretKey(Scalar::from_bytes_mod_order(seed));
        scrub_bytes(&mut seed);

        let hop_pub = self.meta.generate_stealth_address(&hop_secret);
        self.last_hop = Pubkey32(hop_pub.0.compress().to_bytes());
        self.dispatched_count = self.dispatched_count.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_stealth_transport_dksap_and_errors() {
        let v_scalar = Scalar::from_bytes_mod_order([3u8; 32]);
        let s_scalar = Scalar::from_bytes_mod_order([7u8; 32]);
        let meta = StealthMetaAddress {
            view_pubkey: PublicKey(v_scalar * ED25519_BASEPOINT_POINT),
            spend_pubkey: PublicKey(s_scalar * ED25519_BASEPOINT_POINT),
        };

        // Verification de la formule DKSAP P = H(r * V) * G + S
        let eph = SecretKey(Scalar::from_bytes_mod_order([9u8; 32]));
        let derived = meta.generate_stealth_address(&eph);
        let shared = eph.0 * meta.view_pubkey.0;
        let f = Scalar::from_bytes_mod_order(shared.compress().to_bytes());
        let expected = f * ED25519_BASEPOINT_POINT + meta.spend_pubkey.0;
        let wrong = f * ED25519_BASEPOINT_POINT + meta.view_pubkey.0;
        assert_eq!(derived.0.compress().to_bytes(), expected.compress().to_bytes());
        assert_ne!(derived.0.compress().to_bytes(), wrong.compress().to_bytes());

        // Dispath opaque + rotation de saut furtif + purge RAM
        let mut router = StealthRouter::new(meta);
        router
            .dispatch_opaque(b"PANOPTIC_OPAQUE_V1")
            .expect("dispatch 1 ok");
        assert_eq!(router.dispatched_count(), 1);
        assert_eq!(router.last_envelope(), b"PANOPTIC_OPAQUE_V1");
        let hop1 = router.last_hop();
        assert_ne!(hop1.0, [0u8; 32]);

        router
            .dispatch_opaque(b"PANOPTIC_OPAQUE_V1")
            .expect("dispatch 2 ok");
        assert_ne!(router.last_hop().0, hop1.0);

        router.purge();
        assert!(router.last_envelope().is_empty());
        assert_eq!(router.last_hop().0, [0u8; 32]);

        // Cas d'erreurs ABI
        assert!(matches!(
                router.dispatch_opaque(&[]),
                Err(PanopticError::RouteUnavailable)
        ));
        let oversized = [0x42u8; BLOCK_SIZE + 1 ];
        assert!(matches!(
                router.dispatch_opaque(&oversized),
                Err(PanopticError::BufferTooSmall)
        ));
        router.set_active(false);
        assert!(matches!(
                router.dispatch_opaque(b"blocked"),
                Err(PanopticError::RouteUnavailable)
        ));
}
}
