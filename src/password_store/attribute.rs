use keepass::db::Entry as KeepassEntry;
use keepass::db::fields as kp_fields;
use std::fmt;
use zeroize::Zeroize;

use crate::utils::strip_newlines;

const LOCK_ICON: &str = "\u{f084}";

#[derive(Clone, PartialEq, Eq)]
pub enum FieldKind {
    Password,
    Username,
    Totp,
    Url,
    Custom(String),
}

impl FieldKind {
    pub fn name(&self) -> &str {
        match self {
            FieldKind::Password => "Password",
            FieldKind::Username => "Username",
            FieldKind::Totp => "OTP",
            FieldKind::Url => "URL",
            FieldKind::Custom(name) => name,
        }
    }

    fn keepass_name(&self) -> Option<&'static str> {
        match self {
            FieldKind::Password => Some(kp_fields::PASSWORD),
            FieldKind::Username => Some(kp_fields::USERNAME),
            FieldKind::Totp => Some(kp_fields::OTP),
            FieldKind::Url => Some(kp_fields::URL),
            FieldKind::Custom(_) => None,
        }
    }
}

#[derive(Eq, PartialEq)]
pub struct Attribute {
    pub kind: FieldKind,
    pub protected: bool,
    pub value: String,
}

impl Attribute {
    pub fn empty(kind: FieldKind) -> Self {
        Attribute {
            kind,
            protected: false,
            value: String::new(),
        }
    }

    pub fn from_keepass(entry: &KeepassEntry, kind: FieldKind) -> Self {
        let value = kind.keepass_name().and_then(|name| entry.fields.get(name));
        match value {
            Some(value) => Attribute {
                kind,
                protected: value.is_protected(),
                value: value.get().clone(),
            },
            None => Attribute::empty(kind),
        }
    }
}

impl fmt::Display for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.protected {
            LOCK_ICON
        } else {
            self.value.as_str()
        };
        f.write_str(&strip_newlines(&format!("{}: {}", self.kind.name(), value)))
    }
}

impl Zeroize for Attribute {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}
