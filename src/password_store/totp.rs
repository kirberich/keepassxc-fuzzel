use keepass::db::Entry as KeepassEntry;
use keepass::db::fields as kp_fields;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use url::Url;

pub struct TotpSettings {
    totp: Totp,
}

impl TotpSettings {
    pub fn resolve(entry: &KeepassEntry) -> Option<Self> {
        let value = entry.fields.get(kp_fields::OTP)?;
        let totp = parse(value.get())?;
        Some(Self { totp })
    }

    pub fn code_now(&self) -> Option<String> {
        Some(self.totp.generate_current().to_string())
    }
}

fn parse(raw: &str) -> Option<Totp> {
    let url = Url::parse(raw).ok()?;
    if url.scheme() != "otpauth" {
        return None;
    }

    let mut secret = String::new();
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algorithm = Algorithm::SHA1;
    let mut steam = false;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "secret" => secret = value.into_owned(),
            "digits" => digits = value.parse().unwrap_or(0),
            "period" => period = value.parse().unwrap_or(0),
            "algorithm" => algorithm = value.parse().unwrap_or(Algorithm::SHA1),
            "encoder" => steam = value.eq_ignore_ascii_case("steam"),
            _ => {}
        }
    }

    let secret = sanitize_secret(&secret)?;
    let secret = Secret::try_from_base32(secret).ok()?;
    if secret.is_empty() {
        return None;
    }

    let (algorithm, digits) = if steam {
        (Algorithm::Steam, 5)
    } else {
        (algorithm, digits.clamp(1, 9) as u8)
    };

    Some(
        Builder::new()
            .with_algorithm(algorithm)
            .with_digits(digits)
            .with_step_duration(period.clamp(1, 86400))
            .with_secret(secret)
            .build_noncompliant(),
    )
}

fn sanitize_secret(secret: &str) -> Option<String> {
    let mut sanitized = String::with_capacity(secret.len());
    for character in secret.chars() {
        match character {
            '0' => sanitized.push('O'),
            '1' => sanitized.push('L'),
            '8' => sanitized.push('B'),
            'A'..='Z' | 'a'..='z' | '2'..='7' => sanitized.push(character.to_ascii_uppercase()),
            _ => {}
        }
    }
    matches!(sanitized.len() % 8, 0 | 2 | 4 | 5 | 7).then_some(sanitized)
}
