use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::crypto::sha256_hex;

/// Warning threshold in days before X.509 certificate expiration.
pub const X509_EXPIRING_SOON_DAYS: i64 = 30;

/// Parsed metadata for an X.509 certificate stored in the Secrets Vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct X509CertMetadata {
    pub subject: String,
    pub issuer: String,
    pub san: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub fingerprint_sha256: String,
    pub expiring_soon: bool,
}

/// Parses PEM-encoded X.509 certificate(s) and extracts metadata from the leaf certificate
/// (the first valid `CERTIFICATE` PEM block). Returns `None` for non-certificate secrets.
pub fn parse_pem_x509_metadata(pem_text: &str, now: DateTime<Utc>) -> Option<X509CertMetadata> {
    const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
    const END_CERT: &str = "-----END CERTIFICATE-----";

    let mut in_cert = false;
    let mut b64_buf = String::new();

    for raw_line in pem_text.lines() {
        let line = raw_line.trim();
        if line == BEGIN_CERT {
            in_cert = true;
            b64_buf.clear();
            continue;
        }
        if line == END_CERT {
            if in_cert {
                in_cert = false;
                if let Ok(der) = BASE64_STD.decode(b64_buf.as_bytes())
                    && let Some(meta) = parse_der_x509_metadata(&der, now)
                {
                    return Some(meta);
                }
                b64_buf.clear();
            }
            continue;
        }
        if in_cert {
            for ch in line.chars() {
                if !ch.is_ascii_whitespace() {
                    b64_buf.push(ch);
                }
            }
        }
    }

    None
}

/// Parses a single DER-encoded X.509 certificate without external ASN.1 crates.
/// Panic-free and bounds-checked on all inputs.
pub fn parse_der_x509_metadata(der: &[u8], now: DateTime<Utc>) -> Option<X509CertMetadata> {
    if der.is_empty() {
        return None;
    }

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_body, _) = der_read_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = der_read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = der_read_tlv(tbs)?;
        tbs = rest;
    }

    // serialNumber INTEGER (0x02)
    let (ser_tag, _, rest) = der_read_tlv(tbs)?;
    if ser_tag != 0x02 {
        return None;
    }
    tbs = rest;

    // signature AlgorithmIdentifier (SEQUENCE)
    let (sig_tag, _, rest) = der_read_tlv(tbs)?;
    if sig_tag != 0x30 {
        return None;
    }
    tbs = rest;

    // issuer Name (SEQUENCE)
    let (iss_tag, iss_body, rest) = der_read_tlv(tbs)?;
    if iss_tag != 0x30 {
        return None;
    }
    let issuer = parse_x509_name(iss_body);
    tbs = rest;

    // validity Validity (SEQUENCE { notBefore Time, notAfter Time })
    let (val_tag, val_body, rest) = der_read_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_bytes, val_rest) = der_read_tlv(val_body)?;
    let (na_tag, na_bytes, _) = der_read_tlv(val_rest)?;
    let not_before_dt = parse_asn1_time(nb_tag, nb_bytes)?;
    let not_after_dt = parse_asn1_time(na_tag, na_bytes)?;
    tbs = rest;

    // subject Name (SEQUENCE)
    let (sub_tag, sub_body, rest) = der_read_tlv(tbs)?;
    if sub_tag != 0x30 {
        return None;
    }
    let subject = parse_x509_name(sub_body);
    tbs = rest;

    // subjectPublicKeyInfo (SEQUENCE)
    let (spki_tag, _, mut rest) = der_read_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }

    let mut san = Vec::new();
    // Scan remaining optional tagged fields for [3] EXPLICIT Extensions (0xA3).
    while !rest.is_empty() {
        let Some((tag, val, next)) = der_read_tlv(rest) else {
            break;
        };
        if tag == 0xA3 {
            parse_x509_san_extensions(val, &mut san);
            break;
        }
        rest = next;
    }

    let days_remaining = (not_after_dt - now).num_days();
    let expiring_soon = days_remaining < X509_EXPIRING_SOON_DAYS;
    let fingerprint_sha256 = sha256_hex(der);

    Some(X509CertMetadata {
        subject,
        issuer,
        san,
        not_before: not_before_dt.to_rfc3339_opts(SecondsFormat::Secs, true),
        not_after: not_after_dt.to_rfc3339_opts(SecondsFormat::Secs, true),
        days_remaining,
        fingerprint_sha256,
        expiring_soon,
    })
}

/// Recomputes `days_remaining` and `expiring_soon` inside `metadata.x509` relative to `now`
/// without needing to decrypt the underlying certificate secret.
pub fn refresh_x509_metadata(metadata: &mut serde_json::Value, now: DateTime<Utc>) {
    let Some(x509_obj) = metadata.get_mut("x509").and_then(|v| v.as_object_mut()) else {
        return;
    };
    let Some(not_after_str) = x509_obj.get("not_after").and_then(|v| v.as_str()) else {
        return;
    };
    let Ok(not_after_dt) = DateTime::parse_from_rfc3339(not_after_str) else {
        return;
    };
    let days_remaining = (not_after_dt.with_timezone(&Utc) - now).num_days();
    x509_obj.insert(
        "days_remaining".to_owned(),
        serde_json::json!(days_remaining),
    );
    x509_obj.insert(
        "expiring_soon".to_owned(),
        serde_json::json!(days_remaining < X509_EXPIRING_SOON_DAYS),
    );
}

fn der_read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &first_len = input.get(1)?;
    let (len, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + num_bytes)?;
        let mut len = 0usize;
        for &b in len_slice {
            len = len.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, value, rest))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<DateTime<Utc>> {
    let s = std::str::from_utf8(bytes).ok()?;
    match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
        0x17 => {
            let core = s.strip_suffix('Z')?;
            if core.len() != 12 || !core.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let yy: i32 = core[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month: u32 = core[2..4].parse().ok()?;
            let day: u32 = core[4..6].parse().ok()?;
            let hour: u32 = core[6..8].parse().ok()?;
            let min: u32 = core[8..10].parse().ok()?;
            let sec: u32 = core[10..12].parse().ok()?;
            let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
            Some(DateTime::from_naive_utc_and_offset(naive, Utc))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ (or with optional fractional seconds .sss)
        0x18 => {
            let no_z = s.strip_suffix('Z')?;
            let core = if let Some((base, frac)) = no_z.split_once('.') {
                if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                base
            } else {
                no_z
            };
            if core.len() != 14 || !core.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let year: i32 = core[0..4].parse().ok()?;
            let month: u32 = core[4..6].parse().ok()?;
            let day: u32 = core[6..8].parse().ok()?;
            let hour: u32 = core[8..10].parse().ok()?;
            let min: u32 = core[10..12].parse().ok()?;
            let sec: u32 = core[12..14].parse().ok()?;
            let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
            Some(DateTime::from_naive_utc_and_offset(naive, Utc))
        }
        _ => None,
    }
}

fn parse_x509_name(mut body: &[u8]) -> String {
    let mut parts = Vec::new();
    while !body.is_empty() {
        let Some((set_tag, mut set_body, next_rdn)) = der_read_tlv(body) else {
            break;
        };
        body = next_rdn;
        if set_tag != 0x31 {
            continue;
        }
        while !set_body.is_empty() {
            let Some((atv_tag, atv_body, next_atv)) = der_read_tlv(set_body) else {
                break;
            };
            set_body = next_atv;
            if atv_tag != 0x30 {
                continue;
            }
            let Some((oid_tag, oid_bytes, val_rest)) = der_read_tlv(atv_body) else {
                continue;
            };
            if oid_tag != 0x06 {
                continue;
            }
            let Some((val_tag, val_bytes, _)) = der_read_tlv(val_rest) else {
                continue;
            };
            let Some(val_str) = decode_der_string(val_tag, val_bytes) else {
                continue;
            };
            let attr_name = match oid_bytes {
                [0x55, 0x04, 0x03] => "CN",
                [0x55, 0x04, 0x06] => "C",
                [0x55, 0x04, 0x07] => "L",
                [0x55, 0x04, 0x08] => "ST",
                [0x55, 0x04, 0x0A] => "O",
                [0x55, 0x04, 0x0B] => "OU",
                [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01] => "emailAddress",
                _ => continue,
            };
            parts.push(format!("{attr_name}={val_str}"));
        }
    }
    parts.join(",")
}

fn decode_der_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, TeletexString, IA5String, VisibleString
        0x0C | 0x13 | 0x14 | 0x16 | 0x1A => String::from_utf8(bytes.to_vec()).ok(),
        // BMPString (UTF-16BE)
        0x1E if bytes.len().is_multiple_of(2) => {
            let mut units = Vec::with_capacity(bytes.len() / 2);
            for chunk in bytes.chunks_exact(2) {
                units.push(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn parse_x509_san_extensions(ext_wrapper: &[u8], san_out: &mut Vec<String>) {
    let Some((seq_tag, mut exts, _)) = der_read_tlv(ext_wrapper) else {
        return;
    };
    if seq_tag != 0x30 {
        return;
    }
    while !exts.is_empty() {
        let Some((ext_tag, ext_body, next_ext)) = der_read_tlv(exts) else {
            break;
        };
        exts = next_ext;
        if ext_tag != 0x30 {
            continue;
        }
        let Some((oid_tag, oid_bytes, mut rest)) = der_read_tlv(ext_body) else {
            continue;
        };
        // OID 2.5.29.17 = subjectAltName
        if oid_tag != 0x06 || oid_bytes != [0x55, 0x1D, 0x11] {
            continue;
        }
        // Optional critical BOOLEAN (0x01)
        if rest.first() == Some(&0x01) {
            let Some((_, _, after_bool)) = der_read_tlv(rest) else {
                continue;
            };
            rest = after_bool;
        }
        // extnValue OCTET STRING (0x04)
        let Some((oct_tag, oct_bytes, _)) = der_read_tlv(rest) else {
            continue;
        };
        if oct_tag != 0x04 {
            continue;
        }
        // GeneralNames ::= SEQUENCE OF GeneralName
        let Some((gn_seq_tag, mut gns, _)) = der_read_tlv(oct_bytes) else {
            continue;
        };
        if gn_seq_tag != 0x30 {
            continue;
        }
        while !gns.is_empty() {
            let Some((gn_tag, gn_val, next_gn)) = der_read_tlv(gns) else {
                break;
            };
            gns = next_gn;
            match gn_tag {
                // rfc822Name (0x81), dNSName (0x82), uniformResourceIdentifier (0x86)
                0x81 | 0x82 | 0x86 => {
                    if let Ok(s) = std::str::from_utf8(gn_val) {
                        san_out.push(s.to_owned());
                    }
                }
                // iPAddress (0x87)
                0x87 if gn_val.len() == 4 => {
                    let ip = Ipv4Addr::new(gn_val[0], gn_val[1], gn_val[2], gn_val[3]);
                    san_out.push(ip.to_string());
                }
                0x87 if gn_val.len() == 16 => {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(gn_val);
                    san_out.push(Ipv6Addr::from(arr).to_string());
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use proptest::prelude::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for it in items {
            body.extend_from_slice(it);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for it in items {
            body.extend_from_slice(it);
        }
        der_tlv(0x31, &body)
    }

    fn der_name(attrs: &[(&[u8], &str)]) -> Vec<u8> {
        let rdns: Vec<Vec<u8>> = attrs
            .iter()
            .map(|(oid, val)| {
                let atv = der_seq(&[der_tlv(0x06, oid), der_tlv(0x0C, val.as_bytes())]);
                der_set(&[atv])
            })
            .collect();
        der_seq(&rdns)
    }

    fn der_san_ext(dns: &[&str], ips: &[Ipv4Addr], uris: &[&str], emails: &[&str]) -> Vec<u8> {
        let mut gns = Vec::new();
        for e in emails {
            gns.push(der_tlv(0x81, e.as_bytes()));
        }
        for d in dns {
            gns.push(der_tlv(0x82, d.as_bytes()));
        }
        for u in uris {
            gns.push(der_tlv(0x86, u.as_bytes()));
        }
        for ip in ips {
            gns.push(der_tlv(0x87, &ip.octets()));
        }
        let gns_seq = der_seq(&gns);
        let ext = der_seq(&[der_tlv(0x06, &[0x55, 0x1D, 0x11]), der_tlv(0x04, &gns_seq)]);
        der_tlv(0xA3, &der_seq(&[ext]))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_cert_der(
        subject_cn: &str,
        issuer_cn: &str,
        not_before_tag: u8,
        not_before: &str,
        not_after_tag: u8,
        not_after: &str,
        dns: &[&str],
        ips: &[Ipv4Addr],
    ) -> Vec<u8> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();

        // Ed25519 AlgorithmIdentifier (1.3.101.112)
        let alg_id = der_seq(&[der_tlv(0x06, &[0x2B, 0x65, 0x70])]);

        let mut spki_bits = vec![0x00u8];
        spki_bits.extend_from_slice(kp.public_key().as_ref());
        let spki = der_seq(&[alg_id.clone(), der_tlv(0x03, &spki_bits)]);

        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
        let serial = der_tlv(0x02, &[0x01, 0x2A]);
        let issuer = der_name(&[
            (&[0x55, 0x04, 0x0A], "Acme Corp"),
            (&[0x55, 0x04, 0x03], issuer_cn),
        ]);
        let validity = der_seq(&[
            der_tlv(not_before_tag, not_before.as_bytes()),
            der_tlv(not_after_tag, not_after.as_bytes()),
        ]);
        let subject = der_name(&[(&[0x55, 0x04, 0x03], subject_cn)]);
        let exts = der_san_ext(dns, ips, &["spiffe://acme/gw"], &["ops@acme.test"]);

        let tbs = der_seq(&[
            version,
            serial,
            alg_id.clone(),
            issuer,
            validity,
            subject,
            spki,
            exts,
        ]);
        let sig = kp.sign(&tbs);
        let mut sig_bits = vec![0x00u8];
        sig_bits.extend_from_slice(sig.as_ref());

        der_seq(&[tbs, alg_id, der_tlv(0x03, &sig_bits)])
    }

    fn der_to_pem(label: &str, der: &[u8]) -> String {
        let b64 = BASE64_STD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    #[test]
    fn parses_valid_expiring_expired_and_chain_pems() {
        let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();

        // 1. Healthy cert (> 30 days remaining) using UTCTime.
        let healthy_der = build_signed_cert_der(
            "api.acme.test",
            "Acme Root CA",
            0x17,
            "260101000000Z",
            0x17,
            "270101000000Z",
            &["api.acme.test", "*.edge.acme.test"],
            &[Ipv4Addr::new(10, 0, 0, 1)],
        );
        let healthy_pem = der_to_pem("CERTIFICATE", &healthy_der);
        let meta = parse_pem_x509_metadata(&healthy_pem, now).expect("parsed healthy cert");
        assert_eq!(meta.subject, "CN=api.acme.test");
        assert_eq!(meta.issuer, "O=Acme Corp,CN=Acme Root CA");
        assert_eq!(meta.not_before, "2026-01-01T00:00:00Z");
        assert_eq!(meta.not_after, "2027-01-01T00:00:00Z");
        assert_eq!(meta.days_remaining, 214);
        assert!(!meta.expiring_soon);
        assert_eq!(meta.fingerprint_sha256, sha256_hex(&healthy_der));
        assert!(meta.san.contains(&"api.acme.test".to_owned()));
        assert!(meta.san.contains(&"*.edge.acme.test".to_owned()));
        assert!(meta.san.contains(&"10.0.0.1".to_owned()));
        assert!(meta.san.contains(&"spiffe://acme/gw".to_owned()));
        assert!(meta.san.contains(&"ops@acme.test".to_owned()));

        // 2. Expiring soon (< 30 days) using GeneralizedTime.
        let soon_der = build_signed_cert_der(
            "soon.acme.test",
            "Acme Intermediate",
            0x18,
            "20260101000000Z",
            0x18,
            "20260615000000Z",
            &["soon.acme.test"],
            &[],
        );
        // Also test multi-cert chain (leaf first, healthy CA second) and CRLF line endings.
        let chain_pem = format!(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\r\n{}\r\n{}",
            der_to_pem("CERTIFICATE", &soon_der).replace('\n', "\r\n"),
            healthy_pem
        );
        let soon_meta = parse_pem_x509_metadata(&chain_pem, now).expect("parsed leaf of chain");
        assert_eq!(soon_meta.subject, "CN=soon.acme.test");
        assert_eq!(soon_meta.days_remaining, 14);
        assert!(soon_meta.expiring_soon);
        assert_eq!(soon_meta.fingerprint_sha256, sha256_hex(&soon_der));

        // 3. Expired cert (negative days_remaining).
        let expired_der = build_signed_cert_der(
            "old.acme.test",
            "Acme Root CA",
            0x17,
            "250101000000Z",
            0x17,
            "260501000000Z",
            &["old.acme.test"],
            &[],
        );
        let exp_meta =
            parse_pem_x509_metadata(&der_to_pem("CERTIFICATE", &expired_der), now).unwrap();
        assert_eq!(exp_meta.days_remaining, -31);
        assert!(exp_meta.expiring_soon);

        // 4. Refresh helper updates days_remaining & expiring_soon in-place.
        let mut val = serde_json::json!({ "x509": meta });
        let later = Utc.with_ymd_and_hms(2026, 12, 20, 0, 0, 0).unwrap();
        refresh_x509_metadata(&mut val, later);
        assert_eq!(val["x509"]["days_remaining"], 12);
        assert_eq!(val["x509"]["expiring_soon"], true);
    }

    #[test]
    fn non_certificate_inputs_return_none() {
        let now = Utc::now();
        assert!(parse_pem_x509_metadata("sk-live-secret-12345", now).is_none());
        assert!(
            parse_pem_x509_metadata(
                "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----",
                now
            )
            .is_none()
        );
        assert!(
            parse_pem_x509_metadata(
                "-----BEGIN CERTIFICATE-----\nnot-valid-base64!!!\n-----END CERTIFICATE-----",
                now
            )
            .is_none()
        );
        assert!(parse_der_x509_metadata(&[], now).is_none());
        assert!(parse_der_x509_metadata(&[0x30, 0x80, 0x00, 0x00], now).is_none());
    }

    #[test]
    fn generalized_time_rejects_malformed_fractional_seconds() {
        assert!(parse_asn1_time(0x18, b"20551231235959.999Z").is_some());
        assert!(parse_asn1_time(0x18, b"20260101000000Z").is_some());
        assert!(parse_asn1_time(0x18, b"20260101000000.abcZ").is_none());
        assert!(parse_asn1_time(0x18, b"20260101000000.Z").is_none());
        assert!(parse_asn1_time(0x18, b"20260101000000.12.34Z").is_none());

        let bad_der = build_signed_cert_der(
            "bad-time.acme.test",
            "Acme Root CA",
            0x18,
            "20260101000000.abcZ",
            0x18,
            "20270101000000Z",
            &["bad-time.acme.test"],
            &[],
        );
        assert!(parse_der_x509_metadata(&bad_der, Utc::now()).is_none());
    }

    proptest! {
        #[test]
        fn x509_parsers_are_panic_free_on_arbitrary_inputs(
            raw_bytes in prop::collection::vec(any::<u8>(), 0..512),
            raw_text in ".*"
        ) {
            let now = Utc::now();
            let _ = parse_der_x509_metadata(&raw_bytes, now);
            let _ = parse_pem_x509_metadata(&raw_text, now);
        }
    }
}
