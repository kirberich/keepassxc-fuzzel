use std::fmt;

use zeroize::Zeroize;

use crate::utils::strip_newlines;

use super::totp::TotpSettings;

use super::Attribute;

const PRIORITY_FIELDS: [&str; 2] = ["Username", "Password"];

pub struct Entry {
    pub path: String,
    pub password: Attribute,
    pub username: Attribute,
    pub url: Attribute,
    pub attributes: Vec<Attribute>,
    pub totp_settings: Option<TotpSettings>,
    pub private: bool,
}

impl Entry {
    /// Return the entry's fields in display order (username and password first, if present)
    pub fn display_fields(&self) -> Vec<&Attribute> {
        let mut fields: Vec<&Attribute> = vec![&self.username, &self.password, &self.url]
            .into_iter()
            .chain(self.attributes.iter())
            .collect();

        fields.sort_by_key(|field| {
            PRIORITY_FIELDS
                .iter()
                .position(|name| *name == field.kind.name())
                .unwrap_or(usize::MAX)
        });
        fields
    }

    pub fn totp_code(&self) -> Option<String> {
        self.totp_settings.as_ref().and_then(TotpSettings::code_now)
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = if !self.username.protected && !self.username.value.is_empty() {
            format!("{} ({})", self.path, self.username.value)
        } else {
            self.path.clone()
        };
        f.write_str(&strip_newlines(&name))
    }
}

impl Zeroize for Entry {
    fn zeroize(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.attributes.zeroize();
    }
}
