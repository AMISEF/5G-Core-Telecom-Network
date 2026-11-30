// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of Open5GS `lib/crypt/milenage.c` and `lib/crypt/ogs-kdf.c`.
// milenage.c: Copyright (c) 2006-2007 Jouni Malinen <j@w1.fi> (BSD license).
// ogs-kdf.c:  Copyright (C) 2019,2020 by Sukchan Lee <acetcom@gmail.com>.

//! Authentication and key agreement primitives.
//!
//! * [`milenage`]: the 3GPP Milenage algorithm set f1, f1*, f2, f3, f4, f5,
//!   f5* (TS 35.205/35.206), AUTN generation, AUTS resynchronisation and the
//!   UE-side check.
//! * [`kdf`]: the HMAC-SHA-256 key derivation function of TS 33.220 Annex
//!   B.2 and the 5G keys derived from it (TS 33.501 Annex A), plus the EPS
//!   keys of TS 33.401 Annex A.
//!
//! Secret comparisons use constant-time equality, and secret-bearing structs
//! never print their contents through `Debug`.

#![forbid(unsafe_code)]

/// Length of K, OP, OPc, CK, IK and RAND in octets.
pub const KEY_LEN: usize = 16;
/// Length of SQN, AK and SQN xor AK in octets.
pub const SQN_LEN: usize = 6;
/// Length of AMF in octets.
pub const AMF_LEN: usize = 2;
/// Length of AUTN in octets.
pub const AUTN_LEN: usize = 16;
/// Length of AUTS in octets.
pub const AUTS_LEN: usize = 14;
/// Length of the Milenage RES in octets.
pub const RES_LEN: usize = 8;
/// Length of a SHA-256 based key (Kausf, Kseaf, Kamf, KgNB, ...).
pub const SHA256_LEN: usize = 32;

/// Errors returned by this crate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// MAC-A or MAC-S did not verify.
    #[error("MAC verification failed")]
    MacMismatch,
    /// The SUPI given to the Kamf derivation is malformed.
    #[error("invalid SUPI")]
    InvalidSupi,
    /// A KDF parameter was empty or longer than 65535 octets.
    #[error("invalid KDF parameter")]
    InvalidParameter,
}

/// Milenage (TS 35.206).
pub mod milenage {
    use super::{Error, AMF_LEN, AUTN_LEN, AUTS_LEN, KEY_LEN, RES_LEN, SQN_LEN};
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes128;
    use subtle::ConstantTimeEq;

    type Block = [u8; KEY_LEN];

    // Rotation constants r1..r5 of TS 35.206 (c1..c5 are applied inline).
    const R1: u32 = 64;
    const R2: u32 = 0;
    const R3: u32 = 32;
    const R4: u32 = 64;
    const R5: u32 = 96;

    fn encrypt(k: &Block, input: &Block) -> Block {
        let cipher = Aes128::new(k.into());
        let mut block = (*input).into();
        cipher.encrypt_block(&mut block);
        block.into()
    }

    fn xor(a: &Block, b: &Block) -> Block {
        let mut out = [0u8; KEY_LEN];
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
            *o = x ^ y;
        }
        out
    }

    /// `rot(x, r)`: cyclic rotation of a 128-bit value towards the most
    /// significant bit. Replaces `ShiftBits()`/`bits_shift()` in the C code.
    fn rot(x: &Block, r: u32) -> Block {
        u128::from_be_bytes(*x).rotate_left(r).to_be_bytes()
    }

    /// Derives OPc from K and OP. Port of `milenage_opc()`.
    pub fn opc(k: &Block, op: &Block) -> Block {
        xor(&encrypt(k, op), op)
    }

    /// f1 and f1*: returns `(MAC-A, MAC-S)`. Port of `milenage_f1()`.
    pub fn f1(
        opc: &Block,
        k: &Block,
        rand: &Block,
        sqn: &[u8; SQN_LEN],
        amf: &[u8; AMF_LEN],
    ) -> ([u8; 8], [u8; 8]) {
        let temp = encrypt(k, &xor(rand, opc));
        // IN1 = SQN || AMF || SQN || AMF
        let mut in1 = [0u8; KEY_LEN];
        in1[..6].copy_from_slice(sqn);
        in1[6..8].copy_from_slice(amf);
        in1[8..14].copy_from_slice(sqn);
        in1[14..].copy_from_slice(amf);
        // OUT1 = E_K(TEMP xor rot(IN1 xor OPc, r1) xor c1) xor OPc, c1 = 0
        let out1 = xor(&encrypt(k, &xor(&temp, &rot(&xor(&in1, opc), R1))), opc);
        let mut mac_a = [0u8; 8];
        let mut mac_s = [0u8; 8];
        mac_a.copy_from_slice(&out1[..8]);
        mac_s.copy_from_slice(&out1[8..]);
        (mac_a, mac_s)
    }

    /// Outputs of f2, f3, f4, f5 and f5*.
    #[derive(Clone, PartialEq, Eq)]
    pub struct F2345 {
        /// RES (f2).
        pub res: [u8; RES_LEN],
        /// CK (f3).
        pub ck: Block,
        /// IK (f4).
        pub ik: Block,
        /// AK (f5).
        pub ak: [u8; SQN_LEN],
        /// AK* (f5*), used for resynchronisation.
        pub ak_star: [u8; SQN_LEN],
    }

    impl std::fmt::Debug for F2345 {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("F2345 { .. }")
        }
    }

    /// f2, f3, f4, f5 and f5*. Port of `milenage_f2345()`.
    pub fn f2345(opc: &Block, k: &Block, rand: &Block) -> F2345 {
        let temp = encrypt(k, &xor(rand, opc));
        let out = |r: u32, c: u8| {
            let mut x = rot(&xor(&temp, opc), r);
            x[15] ^= c;
            xor(&encrypt(k, &x), opc)
        };
        let out2 = out(R2, 1);
        let out3 = out(R3, 2);
        let out4 = out(R4, 4);
        let out5 = out(R5, 8);

        let mut res = [0u8; RES_LEN];
        let mut ak = [0u8; SQN_LEN];
        let mut ak_star = [0u8; SQN_LEN];
        res.copy_from_slice(&out2[8..]);
        ak.copy_from_slice(&out2[..6]);
        ak_star.copy_from_slice(&out5[..6]);
        F2345 {
            res,
            ck: out3,
            ik: out4,
            ak,
            ak_star,
        }
    }

    /// A network-side authentication vector.
    #[derive(Clone, PartialEq, Eq)]
    pub struct AuthVector {
        /// AUTN = (SQN xor AK) || AMF || MAC-A.
        pub autn: [u8; AUTN_LEN],
        /// Expected response.
        pub xres: [u8; RES_LEN],
        /// Cipher key.
        pub ck: Block,
        /// Integrity key.
        pub ik: Block,
        /// Anonymity key.
        pub ak: [u8; SQN_LEN],
    }

    impl std::fmt::Debug for AuthVector {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("AuthVector { .. }")
        }
    }

    /// Generates AUTN, XRES, CK, IK and AK. Port of `milenage_generate()`.
    pub fn generate(
        opc: &Block,
        amf: &[u8; AMF_LEN],
        k: &Block,
        sqn: &[u8; SQN_LEN],
        rand: &Block,
    ) -> AuthVector {
        let (mac_a, _) = f1(opc, k, rand, sqn, amf);
        let F2345 {
            res, ck, ik, ak, ..
        } = f2345(opc, k, rand);
        let mut autn = [0u8; AUTN_LEN];
        for i in 0..SQN_LEN {
            autn[i] = sqn[i] ^ ak[i];
        }
        autn[6..8].copy_from_slice(amf);
        autn[8..].copy_from_slice(&mac_a);
        AuthVector {
            autn,
            xres: res,
            ck,
            ik,
            ak,
        }
    }

    /// Verifies an AUTS from the UE and recovers SQN_MS.
    /// Port of `milenage_auts()`; MAC-S is compared in constant time.
    pub fn auts(
        opc: &Block,
        k: &Block,
        rand: &Block,
        auts: &[u8; AUTS_LEN],
    ) -> Result<[u8; SQN_LEN], Error> {
        // TS 33.102 6.3.3: AMF is all zeros for resynchronisation.
        let amf = [0u8; AMF_LEN];
        let ak_star = f2345(opc, k, rand).ak_star;
        let mut sqn = [0u8; SQN_LEN];
        for i in 0..SQN_LEN {
            sqn[i] = auts[i] ^ ak_star[i];
        }
        let (_, mac_s) = f1(opc, k, rand, &sqn, &amf);
        if bool::from(mac_s.ct_eq(&auts[6..])) {
            Ok(sqn)
        } else {
            Err(Error::MacMismatch)
        }
    }

    /// Builds an AUTS for SQN_MS (UE side of resynchronisation).
    pub fn build_auts(
        opc: &Block,
        k: &Block,
        rand: &Block,
        sqn_ms: &[u8; SQN_LEN],
    ) -> [u8; AUTS_LEN] {
        let amf = [0u8; AMF_LEN];
        let ak_star = f2345(opc, k, rand).ak_star;
        let (_, mac_s) = f1(opc, k, rand, sqn_ms, &amf);
        let mut out = [0u8; AUTS_LEN];
        for i in 0..SQN_LEN {
            out[i] = sqn_ms[i] ^ ak_star[i];
        }
        out[6..].copy_from_slice(&mac_s);
        out
    }

    /// Result of the UE-side AUTN check.
    #[derive(Clone, PartialEq, Eq)]
    pub enum Check {
        /// The network is authentic; RES, CK and IK are returned.
        Ok {
            /// Response to send to the network.
            res: [u8; RES_LEN],
            /// Cipher key.
            ck: Block,
            /// Integrity key.
            ik: Block,
        },
        /// The received SQN is not fresh; send this AUTS to resynchronise.
        SyncFailure([u8; AUTS_LEN]),
    }

    impl std::fmt::Debug for Check {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Check::Ok { .. } => f.write_str("Check::Ok { .. }"),
                Check::SyncFailure(_) => f.write_str("Check::SyncFailure(..)"),
            }
        }
    }

    /// UE-side verification of AUTN. Port of `milenage_check()`.
    ///
    /// `sqn` is the highest SQN the UE has accepted. A received SQN that is
    /// not greater than it triggers resynchronisation, as in the C code.
    pub fn check(
        opc: &Block,
        k: &Block,
        sqn: &[u8; SQN_LEN],
        rand: &Block,
        autn: &[u8; AUTN_LEN],
    ) -> Result<Check, Error> {
        let F2345 {
            res, ck, ik, ak, ..
        } = f2345(opc, k, rand);
        let mut rx_sqn = [0u8; SQN_LEN];
        for i in 0..SQN_LEN {
            rx_sqn[i] = autn[i] ^ ak[i];
        }
        if rx_sqn <= *sqn {
            return Ok(Check::SyncFailure(build_auts(opc, k, rand, sqn)));
        }
        let mut amf = [0u8; AMF_LEN];
        amf.copy_from_slice(&autn[6..8]);
        let (mac_a, _) = f1(opc, k, rand, &rx_sqn, &amf);
        if bool::from(mac_a.ct_eq(&autn[8..])) {
            Ok(Check::Ok { res, ck, ik })
        } else {
            Err(Error::MacMismatch)
        }
    }

    /// GSM-Milenage (TS 55.205): returns `(SRES, Kc)`. Port of `gsm_milenage()`.
    pub fn gsm(opc: &Block, k: &Block, rand: &Block) -> ([u8; 4], [u8; 8]) {
        let F2345 { res, ck, ik, .. } = f2345(opc, k, rand);
        let mut kc = [0u8; 8];
        for i in 0..8 {
            kc[i] = ck[i] ^ ck[i + 8] ^ ik[i] ^ ik[i + 8];
        }
        let mut sres = [0u8; 4];
        for i in 0..4 {
            sres[i] = res[i] ^ res[i + 4];
        }
        (sres, kc)
    }
}

/// Key derivation (TS 33.220 Annex B.2, TS 33.501 Annex A, TS 33.401 Annex A).
pub mod kdf {
    use super::{Error, KEY_LEN, SHA256_LEN, SQN_LEN};
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};

    type HmacSha256 = Hmac<Sha256>;

    /// Function codes (FC) of TS 33.501 Annex A and TS 33.401 Annex A.
    pub mod fc {
        /// KASME (TS 33.401 A.2).
        pub const KASME: u8 = 0x10;
        /// KeNB (TS 33.401 A.3).
        pub const KENB: u8 = 0x11;
        /// NH for eNB (TS 33.401 A.4).
        pub const NH_ENB: u8 = 0x12;
        /// EPS algorithm keys (TS 33.401 A.7).
        pub const EPS_ALGORITHM_KEY: u8 = 0x15;
        /// 5GS algorithm keys (TS 33.501 A.8).
        pub const ALGORITHM_KEY_5GS: u8 = 0x69;
        /// Kausf (TS 33.501 A.2).
        pub const KAUSF: u8 = 0x6A;
        /// RES* / XRES* (TS 33.501 A.4).
        pub const RES_STAR: u8 = 0x6B;
        /// Kseaf (TS 33.501 A.6).
        pub const KSEAF: u8 = 0x6C;
        /// Kamf (TS 33.501 A.7).
        pub const KAMF: u8 = 0x6D;
        /// KgNB and KN3IWF (TS 33.501 A.9).
        pub const KGNB_KN3IWF: u8 = 0x6E;
        /// NH for gNB (TS 33.501 A.10).
        pub const NH_GNB: u8 = 0x6F;
    }

    /// Algorithm type distinguishers (TS 33.501 Table A.8-1).
    pub mod algorithm_type {
        /// N-NAS-enc-alg.
        pub const NAS_ENC: u8 = 0x01;
        /// N-NAS-int-alg.
        pub const NAS_INT: u8 = 0x02;
        /// N-RRC-enc-alg.
        pub const RRC_ENC: u8 = 0x03;
        /// N-RRC-int-alg.
        pub const RRC_INT: u8 = 0x04;
        /// N-UP-enc-alg.
        pub const UP_ENC: u8 = 0x05;
        /// N-UP-int-alg.
        pub const UP_INT: u8 = 0x06;
    }

    /// Access type distinguishers (TS 33.501 Table A.9-1).
    pub mod access_type {
        /// 3GPP access.
        pub const THREE_GPP: u8 = 0x01;
        /// Non-3GPP access.
        pub const NON_THREE_GPP: u8 = 0x02;
    }

    /// The generic KDF of TS 33.220 B.2.0:
    /// `HMAC-SHA-256(key, FC || P0 || L0 || P1 || L1 || ...)`.
    ///
    /// Port of `ogs_kdf_common()`. Every parameter must be 1..=65535 octets.
    pub fn kdf(key: &[u8], fc: u8, params: &[&[u8]]) -> Result<[u8; SHA256_LEN], Error> {
        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| Error::InvalidParameter)?;
        mac.update(&[fc]);
        for p in params {
            let len = u16::try_from(p.len()).map_err(|_| Error::InvalidParameter)?;
            if len == 0 {
                return Err(Error::InvalidParameter);
            }
            mac.update(p);
            mac.update(&len.to_be_bytes());
        }
        Ok(mac.finalize().into_bytes().into())
    }

    fn ck_ik(ck: &[u8; KEY_LEN], ik: &[u8; KEY_LEN]) -> [u8; 2 * KEY_LEN] {
        let mut key = [0u8; 2 * KEY_LEN];
        key[..KEY_LEN].copy_from_slice(ck);
        key[KEY_LEN..].copy_from_slice(ik);
        key
    }

    fn low_half(x: &[u8; SHA256_LEN]) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(&x[KEY_LEN..]);
        out
    }

    /// Kausf (TS 33.501 A.2). Port of `ogs_kdf_kausf()`.
    pub fn kausf(
        ck: &[u8; KEY_LEN],
        ik: &[u8; KEY_LEN],
        serving_network_name: &str,
        sqn_xor_ak: &[u8; SQN_LEN],
    ) -> Result<[u8; SHA256_LEN], Error> {
        kdf(
            &ck_ik(ck, ik),
            fc::KAUSF,
            &[serving_network_name.as_bytes(), sqn_xor_ak],
        )
    }

    /// RES* / XRES* (TS 33.501 A.4). Port of `ogs_kdf_xres_star()`.
    pub fn xres_star(
        ck: &[u8; KEY_LEN],
        ik: &[u8; KEY_LEN],
        serving_network_name: &str,
        rand: &[u8; KEY_LEN],
        xres: &[u8],
    ) -> Result<[u8; KEY_LEN], Error> {
        let out = kdf(
            &ck_ik(ck, ik),
            fc::RES_STAR,
            &[serving_network_name.as_bytes(), rand, xres],
        )?;
        Ok(low_half(&out))
    }

    /// HRES* / HXRES* (TS 33.501 A.5). Port of `ogs_kdf_hxres_star()`.
    pub fn hxres_star(rand: &[u8; KEY_LEN], xres_star: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
        let mut h = Sha256::new();
        h.update(rand);
        h.update(xres_star);
        let out: [u8; SHA256_LEN] = h.finalize().into();
        low_half(&out)
    }

    /// Kseaf (TS 33.501 A.6). Port of `ogs_kdf_kseaf()`.
    pub fn kseaf(
        serving_network_name: &str,
        kausf: &[u8; SHA256_LEN],
    ) -> Result<[u8; SHA256_LEN], Error> {
        kdf(kausf, fc::KSEAF, &[serving_network_name.as_bytes()])
    }

    /// Kamf (TS 33.501 A.7). Port of `ogs_kdf_kamf()`.
    ///
    /// `supi` is a typed identity such as `imsi-999700000000001`; only the
    /// value part enters the derivation, as in Open5GS.
    pub fn kamf(
        supi: &str,
        abba: &[u8],
        kseaf: &[u8; SHA256_LEN],
    ) -> Result<[u8; SHA256_LEN], Error> {
        let value = a5gc_core::identity_value(supi).map_err(|_| Error::InvalidSupi)?;
        kdf(kseaf, fc::KAMF, &[value.as_bytes(), abba])
    }

    /// 5G NAS/RRC/UP algorithm key (TS 33.501 A.8). Port of `ogs_kdf_nas_5gs()`.
    pub fn algorithm_key_5gs(
        algorithm_type: u8,
        algorithm_id: u8,
        kamf: &[u8; SHA256_LEN],
    ) -> Result<[u8; KEY_LEN], Error> {
        let out = kdf(
            kamf,
            fc::ALGORITHM_KEY_5GS,
            &[&[algorithm_type], &[algorithm_id]],
        )?;
        Ok(low_half(&out))
    }

    /// KgNB / KN3IWF (TS 33.501 A.9). Port of `ogs_kdf_kgnb_and_kn3iwf()`.
    pub fn kgnb(
        kamf: &[u8; SHA256_LEN],
        ul_count: u32,
        access_type: u8,
    ) -> Result<[u8; SHA256_LEN], Error> {
        kdf(
            kamf,
            fc::KGNB_KN3IWF,
            &[&ul_count.to_be_bytes(), &[access_type]],
        )
    }

    /// NH for gNB (TS 33.501 A.10). Port of `ogs_kdf_nh_gnb()`.
    pub fn nh_gnb(
        kamf: &[u8; SHA256_LEN],
        sync_input: &[u8; SHA256_LEN],
    ) -> Result<[u8; SHA256_LEN], Error> {
        kdf(kamf, fc::NH_GNB, &[sync_input])
    }

    /// Keys from the ANSI X9.63 KDF used by SUCI protection profiles A and B
    /// (TS 33.501 C.3.4).
    #[derive(Clone, PartialEq, Eq)]
    pub struct X963Keys {
        /// Encryption key.
        pub ek: [u8; KEY_LEN],
        /// Initial counter block.
        pub icb: [u8; KEY_LEN],
        /// MAC key.
        pub mk: [u8; SHA256_LEN],
    }

    impl std::fmt::Debug for X963Keys {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("X963Keys { .. }")
        }
    }

    /// ANSI X9.63 KDF with SHA-256. Port of `ogs_kdf_ansi_x963()`.
    pub fn ansi_x963(z: &[u8], info: &[u8]) -> X963Keys {
        let block = |counter: u32| -> [u8; SHA256_LEN] {
            let mut h = Sha256::new();
            h.update(z);
            h.update(counter.to_be_bytes());
            h.update(info);
            h.finalize().into()
        };
        let first = block(1);
        let mut ek = [0u8; KEY_LEN];
        let mut icb = [0u8; KEY_LEN];
        ek.copy_from_slice(&first[..KEY_LEN]);
        icb.copy_from_slice(&first[KEY_LEN..]);
        X963Keys {
            ek,
            icb,
            mk: block(2),
        }
    }

    /// KASME (TS 33.401 A.2). Port of `ogs_auc_kasme()`.
    pub fn kasme(
        ck: &[u8; KEY_LEN],
        ik: &[u8; KEY_LEN],
        plmn_id: &[u8; 3],
        sqn: &[u8; SQN_LEN],
        ak: &[u8; SQN_LEN],
    ) -> Result<[u8; SHA256_LEN], Error> {
        let mut sqn_xor_ak = [0u8; SQN_LEN];
        for i in 0..SQN_LEN {
            sqn_xor_ak[i] = sqn[i] ^ ak[i];
        }
        kdf(&ck_ik(ck, ik), fc::KASME, &[plmn_id, &sqn_xor_ak])
    }

    /// KeNB (TS 33.401 A.3). Port of `ogs_kdf_kenb()`.
    pub fn kenb(kasme: &[u8; SHA256_LEN], ul_count: u32) -> Result<[u8; SHA256_LEN], Error> {
        kdf(kasme, fc::KENB, &[&ul_count.to_be_bytes()])
    }

    /// NH for eNB (TS 33.401 A.4). Port of `ogs_kdf_nh_enb()`.
    pub fn nh_enb(
        kasme: &[u8; SHA256_LEN],
        sync_input: &[u8; SHA256_LEN],
    ) -> Result<[u8; SHA256_LEN], Error> {
        kdf(kasme, fc::NH_ENB, &[sync_input])
    }

    /// EPS NAS algorithm key (TS 33.401 A.7). Port of `ogs_kdf_nas_eps()`.
    pub fn algorithm_key_eps(
        algorithm_type: u8,
        algorithm_id: u8,
        kasme: &[u8; SHA256_LEN],
    ) -> Result<[u8; KEY_LEN], Error> {
        let out = kdf(
            kasme,
            fc::EPS_ALGORITHM_KEY,
            &[&[algorithm_type], &[algorithm_id]],
        )?;
        Ok(low_half(&out))
    }

    /// HASH_MME (TS 33.401 Annex I): last 8 octets of
    /// `HMAC-SHA-256(0^256, message)`. Port of `ogs_kdf_hash_mme()`.
    pub fn hash_mme(message: &[u8]) -> Result<[u8; 8], Error> {
        let mut mac =
            HmacSha256::new_from_slice(&[0u8; 32]).map_err(|_| Error::InvalidParameter)?;
        mac.update(message);
        let out: [u8; SHA256_LEN] = mac.finalize().into_bytes().into();
        let mut h = [0u8; 8];
        h.copy_from_slice(&out[24..]);
        Ok(h)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::kdf;
    use super::milenage::{self, Check};

    fn h<const N: usize>(s: &str) -> [u8; N] {
        let v = hex::decode(s.replace(' ', "")).unwrap();
        v.try_into().unwrap()
    }

    // 3GPP TS 35.208 test set 1, also used by Open5GS tests/unit/security-test.c
    const K: &str = "465b5ce8 b199b49f aa5f0a2e e238a6bc";
    const RAND: &str = "23553cbe 9637a89d 218ae64d ae47bf35";
    const SQN: &str = "ff9bb4d0 b607";
    const AMF: &str = "b9b9";
    const OP: &str = "cdc202d5 123e20f6 2b6d676a c72cb318";
    const OPC: &str = "cd63cb71 954a9f4e 48a5994e 37a02baf";
    const RES: &str = "a54211d5 e3ba50bf";
    const CK: &str = "b40ba9a3 c58b2a05 bbf0d987 b21bf8cb";
    const IK: &str = "f769bcd7 51044604 12767271 1c6d3441";
    const AK: &str = "aa689c64 8370";

    #[test]
    fn ts_35_208_test_set_1() {
        let k = h::<16>(K);
        let rand = h::<16>(RAND);
        let opc = milenage::opc(&k, &h::<16>(OP));
        assert_eq!(opc, h::<16>(OPC));

        let (mac_a, mac_s) = milenage::f1(&opc, &k, &rand, &h(SQN), &h(AMF));
        assert_eq!(mac_a, h::<8>("4a9ffac3 54dfafb3"));
        assert_eq!(mac_s, h::<8>("01cfaf9e c4e871e9"));

        let o = milenage::f2345(&opc, &k, &rand);
        assert_eq!(o.res, h::<8>(RES));
        assert_eq!(o.ck, h::<16>(CK));
        assert_eq!(o.ik, h::<16>(IK));
        assert_eq!(o.ak, h::<6>(AK));
        assert_eq!(o.ak_star, h::<6>("451e8bec a43b"));
    }

    #[test]
    fn generate_then_ue_check_round_trip() {
        let k = h::<16>(K);
        let rand = h::<16>(RAND);
        let opc = h::<16>(OPC);
        let sqn = h::<6>(SQN);
        let av = milenage::generate(&opc, &h(AMF), &k, &sqn, &rand);

        // A UE whose last accepted SQN is lower accepts the challenge.
        let mut older = sqn;
        older[5] -= 1;
        match milenage::check(&opc, &k, &older, &rand, &av.autn).unwrap() {
            Check::Ok { res, ck, ik } => {
                assert_eq!(res, av.xres);
                assert_eq!(ck, av.ck);
                assert_eq!(ik, av.ik);
            }
            Check::SyncFailure(_) => panic!("unexpected sync failure"),
        }

        // A UE that already saw this SQN asks to resynchronise, and the
        // network recovers SQN_MS from AUTS.
        match milenage::check(&opc, &k, &sqn, &rand, &av.autn).unwrap() {
            Check::SyncFailure(auts) => {
                assert_eq!(milenage::auts(&opc, &k, &rand, &auts).unwrap(), sqn);
            }
            Check::Ok { .. } => panic!("expected sync failure"),
        }

        // A tampered AUTN is rejected.
        let mut bad = av.autn;
        bad[15] ^= 1;
        assert!(milenage::check(&opc, &k, &older, &rand, &bad).is_err());
    }

    #[test]
    fn auts_rejects_bad_mac() {
        let k = h::<16>(K);
        let rand = h::<16>(RAND);
        let opc = h::<16>(OPC);
        let mut auts = milenage::build_auts(&opc, &k, &rand, &h(SQN));
        auts[13] ^= 0x80;
        assert!(milenage::auts(&opc, &k, &rand, &auts).is_err());
    }

    #[test]
    fn gsm_milenage_folds_res_and_keys() {
        let k = h::<16>(K);
        let rand = h::<16>(RAND);
        let opc = h::<16>(OPC);
        let o = milenage::f2345(&opc, &k, &rand);
        let (sres, kc) = milenage::gsm(&opc, &k, &rand);
        for i in 0..4 {
            assert_eq!(sres[i], o.res[i] ^ o.res[i + 4]);
        }
        for i in 0..8 {
            assert_eq!(kc[i], o.ck[i] ^ o.ck[i + 8] ^ o.ik[i] ^ o.ik[i + 8]);
        }
    }

    // Expected values below come from an independent implementation of
    // TS 33.220 B.2.0 (Python hmac/hashlib), fed with test set 1 outputs.
    const SNN: &str = "5G:mnc070.mcc999.3gppnetwork.org";

    #[test]
    fn kdf_input_layout() {
        let out = kdf::kdf(&[0x0b; 32], 0x6c, &[b"ab"]).unwrap();
        assert_eq!(
            out,
            h::<32>("d33ed03df1f9b8a8a914a472076849396c9df8e0e8960a5d4b1cb4557526d2fb")
        );
        assert!(kdf::kdf(&[0; 32], 0x6c, &[b""]).is_err());
    }

    #[test]
    fn five_g_aka_key_hierarchy() {
        let ck = h::<16>(CK);
        let ik = h::<16>(IK);
        let rand = h::<16>(RAND);
        let sqn = h::<6>(SQN);
        let ak = h::<6>(AK);
        let mut sqn_xor_ak = [0u8; 6];
        for i in 0..6 {
            sqn_xor_ak[i] = sqn[i] ^ ak[i];
        }

        let xres_star = kdf::xres_star(&ck, &ik, SNN, &rand, &h::<8>(RES)).unwrap();
        assert_eq!(xres_star, h::<16>("dd7ccf2eb8c36ef1f67062c553788357"));
        assert_eq!(
            kdf::hxres_star(&rand, &xres_star),
            h::<16>("7da719c61657096d0725d6d975a53f3d")
        );
        let kausf = kdf::kausf(&ck, &ik, SNN, &sqn_xor_ak).unwrap();
        assert_eq!(
            kausf,
            h::<32>("75e57ab670ad4d0c1ee03b6e68250af7bd0e66ab2f9d74f5faccd126dc25d69c")
        );
        let kseaf = kdf::kseaf(SNN, &kausf).unwrap();
        assert_eq!(
            kseaf,
            h::<32>("5beb161059b19911976c78676691a98692312643257d3db7e07c6bb34dda59d9")
        );
        let kamf = kdf::kamf("imsi-999700000000001", &[0, 0], &kseaf).unwrap();
        assert_eq!(
            kamf,
            h::<32>("e6898699d34d65a3ca1142394d456eb2fa1c79b5b2404ae75e558d8f9dbed7cb")
        );
        let knas_int = kdf::algorithm_key_5gs(kdf::algorithm_type::NAS_INT, 2, &kamf).unwrap();
        assert_eq!(knas_int, h::<16>("336129bcfeef9ba5b630a6b2e296c4b5"));
        let kgnb = kdf::kgnb(&kamf, 0, kdf::access_type::THREE_GPP).unwrap();
        assert_eq!(
            kgnb,
            h::<32>("a9debe71c1f8a9f620ec41c0ed7a5451836bb60f149e8fb5ade8900bfe56a1e1")
        );
        assert!(kdf::kamf("bad", &[0, 0], &kseaf).is_err());
    }
}
